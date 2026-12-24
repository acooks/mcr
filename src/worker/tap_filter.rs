// SPDX-License-Identifier: Apache-2.0 OR MIT
//! Classic BPF filter for a worker's AF_PACKET tap.
//!
//! The tap is bound with `ETH_P_ALL`, so without a filter every frame the
//! interface receives is copied to userspace, unicast included. The filter
//! keeps what the worker can use:
//!
//! - never a frame this host sent (`PACKET_OUTGOING`), which would loop;
//! - only IPv4;
//! - every multicast destination, so traffic for a group without a rule is
//!   still counted (`rules_not_matched`, `fragments_dropped`);
//! - a unicast destination only if a rule with outputs names it, or, for a
//!   rule with input group 0.0.0.0, its protocol (and UDP port). A fragment
//!   after the first holds no port, so with such a UDP rule every one passes.
//!
//! Offsets are taken from the network header (`SKF_NET_OFF`), so the same
//! program serves Ethernet and layerless (`ARPHRD_NONE`) interfaces.

use crate::ForwardingRule;
use anyhow::Result;
use std::collections::BTreeSet;
use std::net::Ipv4Addr;
use std::os::fd::RawFd;

const BPF_LD: u16 = 0x00;
const BPF_LDX: u16 = 0x01;
const BPF_ALU: u16 = 0x04;
const BPF_JMP: u16 = 0x05;
const BPF_RET: u16 = 0x06;
const BPF_MISC: u16 = 0x07;
const BPF_W: u16 = 0x00;
const BPF_H: u16 = 0x08;
const BPF_B: u16 = 0x10;
const BPF_ABS: u16 = 0x20;
const BPF_IND: u16 = 0x40;
const BPF_MSH: u16 = 0xa0;
const BPF_ADD: u16 = 0x00;
const BPF_MUL: u16 = 0x20;
const BPF_AND: u16 = 0x50;
const BPF_RSH: u16 = 0x70;
const BPF_JEQ: u16 = 0x10;
const BPF_K: u16 = 0x00;
const BPF_X: u16 = 0x08;
const BPF_A: u16 = 0x10;
const BPF_TAX: u16 = 0x00;

const SKF_AD_OFF: u32 = 0xFFFF_F000; // -0x1000
const SKF_AD_PROTOCOL: u32 = 0;
const SKF_AD_PKTTYPE: u32 = 4;
const SKF_NET_OFF: u32 = 0xFFF0_0000; // -0x100000

const PACKET_OUTGOING: u32 = 4;
const ETH_P_IP: u32 = 0x0800;
const ACCEPT: u32 = 0xFFFF;
const MAX_INSNS: usize = 4096; // BPF_MAXINSNS
const MAX_UDP_PORTS: usize = 124; // the skip over the port block is a u8 jump

fn stmt(code: u16, k: u32) -> libc::sock_filter {
    libc::sock_filter {
        code,
        jt: 0,
        jf: 0,
        k,
    }
}

/// `if A == k: accept`, as two instructions so no jump is longer than one.
fn accept_if_eq(prog: &mut Vec<libc::sock_filter>, k: u32) {
    prog.push(libc::sock_filter {
        code: BPF_JMP | BPF_JEQ | BPF_K,
        jt: 0,
        jf: 1,
        k,
    });
    prog.push(stmt(BPF_RET | BPF_K, ACCEPT));
}

/// `if A != k: drop`
fn drop_unless_eq(prog: &mut Vec<libc::sock_filter>, k: u32) {
    prog.push(libc::sock_filter {
        code: BPF_JMP | BPF_JEQ | BPF_K,
        jt: 1,
        jf: 0,
        k,
    });
    prog.push(stmt(BPF_RET | BPF_K, 0));
}

/// The filter for a worker holding `rules`. Rules without outputs (drops)
/// add nothing: their unicast packets are dropped in the kernel instead.
pub fn program<'a>(rules: impl Iterator<Item = &'a ForwardingRule>) -> Vec<libc::sock_filter> {
    let mut dsts = BTreeSet::new();
    let mut protocols = BTreeSet::new();
    let mut udp_ports = BTreeSet::new();
    for rule in rules.filter(|r| !r.outputs.is_empty()) {
        if rule.input_group.is_multicast() {
            continue; // every multicast destination passes
        }
        if rule.input_group != Ipv4Addr::UNSPECIFIED {
            dsts.insert(u32::from(rule.input_group));
        } else if rule.input_protocol == 17 && rule.input_port != 0 {
            udp_ports.insert(rule.input_port as u32);
        } else {
            protocols.insert(rule.input_protocol as u32);
        }
    }
    if udp_ports.len() > MAX_UDP_PORTS {
        protocols.insert(17);
        udp_ports.clear();
    }

    let mut prog = vec![stmt(BPF_LD | BPF_W | BPF_ABS, SKF_AD_OFF + SKF_AD_PKTTYPE)];
    prog.push(libc::sock_filter {
        code: BPF_JMP | BPF_JEQ | BPF_K,
        jt: 0,
        jf: 1,
        k: PACKET_OUTGOING,
    });
    prog.push(stmt(BPF_RET | BPF_K, 0));
    prog.push(stmt(BPF_LD | BPF_H | BPF_ABS, SKF_AD_OFF + SKF_AD_PROTOCOL));
    drop_unless_eq(&mut prog, ETH_P_IP);

    // Multicast: the destination's top four bits are 1110.
    prog.push(stmt(BPF_LD | BPF_W | BPF_ABS, SKF_NET_OFF + 16));
    prog.push(stmt(BPF_ALU | BPF_AND | BPF_K, 0xF000_0000));
    accept_if_eq(&mut prog, 0xE000_0000);

    if !dsts.is_empty() {
        prog.push(stmt(BPF_LD | BPF_W | BPF_ABS, SKF_NET_OFF + 16));
        for dst in &dsts {
            accept_if_eq(&mut prog, *dst);
        }
    }
    if !protocols.is_empty() || !udp_ports.is_empty() {
        prog.push(stmt(BPF_LD | BPF_B | BPF_ABS, SKF_NET_OFF + 9));
        for protocol in &protocols {
            accept_if_eq(&mut prog, *protocol);
        }
    }
    if !udp_ports.is_empty() {
        // Skip the port block unless UDP; X = the IP header length.
        prog.push(libc::sock_filter {
            code: BPF_JMP | BPF_JEQ | BPF_K,
            jt: 0,
            jf: (6 + 2 * udp_ports.len()) as u8,
            k: 17,
        });
        // A fragment offset that is not 0: accept.
        prog.push(stmt(BPF_LD | BPF_H | BPF_ABS, SKF_NET_OFF + 6));
        prog.push(stmt(BPF_ALU | BPF_AND | BPF_K, 0x1fff));
        prog.push(libc::sock_filter {
            code: BPF_JMP | BPF_JEQ | BPF_K,
            jt: 1,
            jf: 0,
            k: 0,
        });
        prog.push(stmt(BPF_RET | BPF_K, ACCEPT));
        prog.push(stmt(BPF_LDX | BPF_B | BPF_MSH, SKF_NET_OFF));
        prog.push(stmt(BPF_LD | BPF_H | BPF_IND, SKF_NET_OFF + 2));
        for port in &udp_ports {
            accept_if_eq(&mut prog, *port);
        }
    }
    prog.push(stmt(BPF_RET | BPF_K, 0));

    if prog.len() > MAX_INSNS {
        // Too many rules for one program: fall back to every IPv4 frame
        // this host did not send. Correct, only slower.
        prog.truncate(6);
        prog.push(stmt(BPF_RET | BPF_K, ACCEPT));
    }
    prog
}

/// Filter for the supervisor's IGMP receive socket, an `ETH_P_IP` AF_PACKET
/// socket bound to no interface: without it every IPv4 packet in the
/// namespace, unicast included, is copied to the supervisor. It keeps IGMP
/// (protocol 2), and with `source_detection` also UDP to a multicast
/// destination, which the receiver reads only to detect direct sources for
/// PIM and MSDP. Without PIM that would wake the supervisor for every
/// multicast datagram on every interface for nothing.
pub fn igmp_recv_program(source_detection: bool) -> Vec<libc::sock_filter> {
    let jump = |k: u32, jt: u8, jf: u8| libc::sock_filter {
        code: BPF_JMP | BPF_JEQ | BPF_K,
        jt,
        jf,
        k,
    };
    let protocol = stmt(BPF_LD | BPF_B | BPF_ABS, SKF_NET_OFF + 9);
    if !source_detection {
        return vec![
            protocol,
            jump(2, 1, 0), // IGMP: accept
            stmt(BPF_RET | BPF_K, 0),
            stmt(BPF_RET | BPF_K, ACCEPT),
        ];
    }
    vec![
        protocol,
        jump(2, 5, 0),                                    // IGMP: accept
        jump(17, 0, 3),                                   // not UDP: drop
        stmt(BPF_LD | BPF_W | BPF_ABS, SKF_NET_OFF + 16), // destination
        stmt(BPF_ALU | BPF_AND | BPF_K, 0xF000_0000),
        jump(0xE000_0000, 1, 0), // 224.0.0.0/4: accept
        stmt(BPF_RET | BPF_K, 0),
        stmt(BPF_RET | BPF_K, ACCEPT),
    ]
}

/// Selects the worker of a frame, for a `PACKET_FANOUT_CBPF` group: the
/// kernel gives the frame to the socket whose place in the group is the
/// result modulo the number of sockets.
///
/// The source and destination address select the worker. So one worker gets
/// all packets of a feed, and they leave in the order that they arrived. It
/// also gets all fragments of a datagram, which it must join. By CPU, as with
/// `PACKET_FANOUT_CPU`, a feed whose packets arrive on two CPUs goes to two
/// workers, and a later packet can leave first.
///
/// The sum is multiplied to mix its bits. The sum alone leaves workers idle
/// for common addresses: 10.0.0.1 to 239.0.0.1, 10.0.0.2 to 239.0.0.2 and so
/// on give only even sums.
pub fn fanout_program() -> Vec<libc::sock_filter> {
    const GOLDEN_RATIO: u32 = 0x9E37_79B1; // 2^32 / 1.618, a prime
    vec![
        // In a frame that is not IPv4, any value: the tap filter of the
        // worker that gets it drops it.
        stmt(BPF_LD | BPF_W | BPF_ABS, SKF_NET_OFF + 12), // source
        stmt(BPF_MISC | BPF_TAX, 0),
        stmt(BPF_LD | BPF_W | BPF_ABS, SKF_NET_OFF + 16), // destination
        stmt(BPF_ALU | BPF_ADD | BPF_X, 0),
        stmt(BPF_ALU | BPF_MUL | BPF_K, GOLDEN_RATIO),
        stmt(BPF_ALU | BPF_RSH | BPF_K, 16),
        stmt(BPF_RET | BPF_A, 0),
    ]
}

/// Attach (or replace) the filter on an AF_PACKET socket.
pub fn attach(fd: RawFd, prog: &[libc::sock_filter]) -> Result<()> {
    set_program(fd, libc::SOL_SOCKET, libc::SO_ATTACH_FILTER, prog)
        .map_err(|e| anyhow::anyhow!("SO_ATTACH_FILTER failed: {e}"))
}

/// Pass `prog` to the kernel as the value of a socket option.
pub(crate) fn set_program(
    fd: RawFd,
    level: libc::c_int,
    option: libc::c_int,
    prog: &[libc::sock_filter],
) -> std::io::Result<()> {
    let fprog = libc::sock_fprog {
        len: prog.len() as u16,
        filter: prog.as_ptr() as *mut libc::sock_filter,
    };
    // SAFETY: fprog points at `prog`, which outlives the call, and its size
    // is passed.
    let r = unsafe {
        libc::setsockopt(
            fd,
            level,
            option,
            &fprog as *const _ as *const libc::c_void,
            std::mem::size_of::<libc::sock_fprog>() as libc::socklen_t,
        )
    };
    if r < 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{EgressMode, OutputDestination, RuleSource, TtlPolicy};

    /// A frame as the filter sees it: the ancillary fields and the IP packet.
    struct Frame {
        pkttype: u32,
        protocol: u32,
        ip: Vec<u8>,
    }

    fn ipv4(protocol: u8, dst: [u8; 4], dport: u16) -> Frame {
        let mut ip = vec![0x45, 0, 0, 28, 0, 0, 0, 0, 64, protocol, 0, 0, 10, 0, 0, 1];
        ip.extend_from_slice(&dst);
        ip.extend_from_slice(&[0x13, 0x88]); // source port
        ip.extend_from_slice(&dport.to_be_bytes());
        ip.extend_from_slice(&[0, 8, 0, 0]);
        Frame {
            pkttype: 0, // PACKET_HOST
            protocol: ETH_P_IP,
            ip,
        }
    }

    /// Classic BPF, as filter.rst defines it, for the opcodes `program` emits.
    /// Returns the accepted length; an out-of-range load drops the frame, as
    /// the kernel does.
    fn run(prog: &[libc::sock_filter], frame: &Frame) -> u32 {
        let load = |off: u32, size: usize| -> Option<u32> {
            let off = off.checked_sub(SKF_NET_OFF)? as usize;
            let bytes = frame.ip.get(off..off + size)?;
            Some(bytes.iter().fold(0, |a, b| (a << 8) | *b as u32))
        };
        let (mut a, mut x, mut pc) = (0u32, 0u32, 0usize);
        loop {
            let i = prog[pc];
            pc += 1;
            match i.code {
                c if c == BPF_LD | BPF_W | BPF_ABS && i.k == SKF_AD_OFF + SKF_AD_PKTTYPE => {
                    a = frame.pkttype
                }
                c if c == BPF_LD | BPF_H | BPF_ABS && i.k == SKF_AD_OFF + SKF_AD_PROTOCOL => {
                    a = frame.protocol
                }
                c if c == BPF_LD | BPF_W | BPF_ABS => match load(i.k, 4) {
                    Some(v) => a = v,
                    None => return 0,
                },
                c if c == BPF_LD | BPF_H | BPF_ABS => match load(i.k, 2) {
                    Some(v) => a = v,
                    None => return 0,
                },
                c if c == BPF_LD | BPF_B | BPF_ABS => match load(i.k, 1) {
                    Some(v) => a = v,
                    None => return 0,
                },
                c if c == BPF_LD | BPF_H | BPF_IND => match load(i.k.wrapping_add(x), 2) {
                    Some(v) => a = v,
                    None => return 0,
                },
                c if c == BPF_LDX | BPF_B | BPF_MSH => match load(i.k, 1) {
                    Some(v) => x = (v & 0xF) * 4,
                    None => return 0,
                },
                c if c == BPF_ALU | BPF_AND | BPF_K => a &= i.k,
                c if c == BPF_JMP | BPF_JEQ | BPF_K => {
                    pc += if a == i.k { i.jt } else { i.jf } as usize
                }
                c if c == BPF_RET | BPF_K => return i.k,
                c => panic!("opcode {c:#x} not emitted by program()"),
            }
        }
    }

    #[test]
    fn igmp_recv_filter_with_source_detection_keeps_igmp_and_multicast_udp() {
        let prog = igmp_recv_program(true);
        let accepted = |protocol: u8, dst: [u8; 4]| run(&prog, &ipv4(protocol, dst, 5000)) > 0;
        assert!(accepted(2, [224, 0, 0, 1]), "IGMP query");
        assert!(accepted(2, [224, 0, 0, 22]), "IGMPv3 report");
        assert!(accepted(17, [239, 2, 3, 1]), "multicast UDP");
        assert!(!accepted(17, [10, 0, 0, 2]), "unicast UDP");
        assert!(!accepted(6, [10, 0, 0, 2]), "TCP");
        assert!(!accepted(50, [239, 2, 3, 1]), "multicast ESP");
    }

    #[test]
    fn igmp_recv_filter_without_source_detection_keeps_igmp_only() {
        let prog = igmp_recv_program(false);
        let accepted = |protocol: u8, dst: [u8; 4]| run(&prog, &ipv4(protocol, dst, 5000)) > 0;
        assert!(accepted(2, [224, 0, 0, 1]), "IGMP query");
        assert!(accepted(2, [224, 0, 0, 22]), "IGMPv3 report");
        assert!(!accepted(17, [239, 2, 3, 1]), "multicast UDP");
        assert!(!accepted(17, [10, 0, 0, 2]), "unicast UDP");
        assert!(!accepted(103, [224, 0, 0, 13]), "PIM");
    }

    fn rule(group: [u8; 4], protocol: u8, port: u16) -> ForwardingRule {
        ForwardingRule {
            rule_id: format!("{group:?}/{protocol}/{port}"),
            name: None,
            input_interface: "eth0".to_string(),
            input_group: group.into(),
            input_port: port,
            input_protocol: protocol,
            input_source: None,
            outputs: vec![OutputDestination {
                group: "239.9.9.9".parse().unwrap(),
                port: 9999,
                interface: "lo".into(),
                ttl: None,
                source_ip: None,
                dst_mac: None,
            }],
            egress: EgressMode::Republish,
            ttl_policy: TtlPolicy::Decrement,
            source: RuleSource::Static,
        }
    }

    const UNICAST: [u8; 4] = [10, 0, 0, 2];

    #[test]
    fn test_no_rules_passes_multicast_only() {
        let prog = program(std::iter::empty());
        assert_eq!(run(&prog, &ipv4(17, [239, 1, 1, 1], 5001)), ACCEPT);
        assert_eq!(run(&prog, &ipv4(17, UNICAST, 5001)), 0);
        let mut outgoing = ipv4(17, [239, 1, 1, 1], 5001);
        outgoing.pkttype = PACKET_OUTGOING;
        assert_eq!(run(&prog, &outgoing), 0);
        let mut ipv6 = ipv4(17, [239, 1, 1, 1], 5001);
        ipv6.protocol = 0x86DD;
        assert_eq!(run(&prog, &ipv6), 0);
    }

    #[test]
    fn test_rules_pass_their_unicast_only() {
        let mut drop_only = rule([0, 0, 0, 0], 6, 0);
        drop_only.outputs.clear();
        let rules = [
            rule(UNICAST, 17, 5001),
            rule([0, 0, 0, 0], 50, 0),
            rule([0, 0, 0, 0], 17, 4789),
            drop_only,
        ];
        let prog = program(rules.iter());
        assert_eq!(
            run(&prog, &ipv4(17, UNICAST, 1)),
            ACCEPT,
            "named destination"
        );
        assert_eq!(
            run(&prog, &ipv4(50, [10, 9, 9, 9], 0)),
            ACCEPT,
            "any-destination ESP"
        );
        assert_eq!(
            run(&prog, &ipv4(17, [10, 9, 9, 9], 4789)),
            ACCEPT,
            "any-destination port"
        );
        assert_eq!(
            run(&prog, &ipv4(17, [10, 9, 9, 9], 4790)),
            0,
            "another port"
        );
        assert_eq!(
            run(&prog, &ipv4(6, [10, 9, 9, 9], 0)),
            0,
            "a rule with no outputs"
        );
    }

    /// A UDP rule for any destination names a port, which only the first
    /// fragment of a datagram holds. The others pass by their offset, and
    /// only if they are UDP.
    #[test]
    fn test_any_destination_port_passes_later_fragments() {
        let prog = program([rule([0, 0, 0, 0], 17, 4789)].iter());
        let fragment = |protocol, flags_offset: u16, port| {
            let mut frame = ipv4(protocol, [10, 9, 9, 9], port);
            frame.ip[6..8].copy_from_slice(&flags_offset.to_be_bytes());
            run(&prog, &frame)
        };
        assert_eq!(fragment(17, 0x2000, 4789), ACCEPT, "first");
        assert_eq!(fragment(17, 0x2000, 1), 0, "first, another port");
        assert_eq!(fragment(17, 0x2001, 1), ACCEPT, "middle");
        assert_eq!(fragment(17, 0x0001, 1), ACCEPT, "last");
        assert_eq!(fragment(17, 0x4000, 1), 0, "whole, with DF");
        assert_eq!(fragment(6, 0x0001, 1), 0, "TCP");
    }

    /// The kernel's verifier accepts each shape of program: no rules, every
    /// clause, and both fallbacks.
    #[test]
    #[ignore = "requires CAP_NET_RAW (run with: cargo test -- --ignored)"]
    fn test_kernel_accepts_programs() {
        use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
        // SAFETY: socket() has no memory preconditions; the fd is owned below.
        let fd = unsafe {
            libc::socket(
                libc::AF_PACKET,
                libc::SOCK_RAW,
                (libc::ETH_P_ALL as u16).to_be() as i32,
            )
        };
        assert!(fd >= 0, "{}", std::io::Error::last_os_error());
        // SAFETY: fd is a socket just created and owned by nothing else.
        let fd = unsafe { OwnedFd::from_raw_fd(fd) };
        let every_clause = [
            rule(UNICAST, 17, 5001),
            rule([0, 0, 0, 0], 50, 0),
            rule([0, 0, 0, 0], 17, 4789),
        ];
        let many_ports: Vec<_> = (0..=MAX_UDP_PORTS as u16)
            .map(|p| rule([0, 0, 0, 0], 17, 10000 + p))
            .collect();
        let most_ports = &many_ports[..MAX_UDP_PORTS];
        let many_rules: Vec<_> = (0..MAX_INSNS as u32 / 2)
            .map(|n| rule((0x0A00_0000 + n).to_be_bytes(), 17, 1))
            .collect();
        for prog in [
            program(std::iter::empty()),
            program(every_clause.iter()),
            program(most_ports.iter()),
            program(many_ports.iter()),
            program(many_rules.iter()),
        ] {
            attach(fd.as_raw_fd(), &prog).unwrap();
        }
    }

    /// Past MAX_UDP_PORTS the port block's skip no longer fits a u8 jump, so
    /// all UDP passes instead.
    #[test]
    fn test_too_many_udp_ports_passes_all_udp() {
        let rules: Vec<_> = (0..=MAX_UDP_PORTS as u16)
            .map(|p| rule([0, 0, 0, 0], 17, 10000 + p))
            .collect();
        let prog = program(rules.iter());
        assert_eq!(run(&prog, &ipv4(17, UNICAST, 1)), ACCEPT);
        assert_eq!(run(&prog, &ipv4(6, UNICAST, 1)), 0);

        let prog = program(rules[..MAX_UDP_PORTS].iter());
        let last = 10000 + MAX_UDP_PORTS as u16 - 1;
        assert_eq!(run(&prog, &ipv4(17, UNICAST, last)), ACCEPT);
        assert_eq!(run(&prog, &ipv4(17, UNICAST, 1)), 0);
    }

    /// Past BPF_MAXINSNS the kernel refuses the program, so every IPv4 frame
    /// this host did not send passes instead.
    #[test]
    fn test_too_many_rules_passes_all_ipv4() {
        let rules: Vec<_> = (0..MAX_INSNS as u32 / 2)
            .map(|n| rule((0x0A00_0000 + n).to_be_bytes(), 17, 1))
            .collect();
        let prog = program(rules.iter());
        assert!(prog.len() <= MAX_INSNS);
        assert_eq!(run(&prog, &ipv4(6, [192, 0, 2, 1], 0)), ACCEPT);
        let mut outgoing = ipv4(6, [192, 0, 2, 1], 0);
        outgoing.pkttype = PACKET_OUTGOING;
        assert_eq!(run(&prog, &outgoing), 0);
        let mut ipv6 = ipv4(6, [192, 0, 2, 1], 0);
        ipv6.protocol = 0x86DD;
        assert_eq!(run(&prog, &ipv6), 0);
    }
}
