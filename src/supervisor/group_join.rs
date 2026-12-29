// SPDX-License-Identifier: Apache-2.0 OR MIT

//! EXPERIMENT: two ways to ask the network for the input groups of the rules.
//! `MCR_JOIN=kernel`: ordinary memberships on idle UDP sockets.
//! `MCR_JOIN=own`: MCR is the IGMP host. It opens only the address filter of
//! the interface and sends and answers IGMP itself.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::net::Ipv4Addr;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use anyhow::Result;

use super::socket_helpers::{self as sh, SocketFlags};
use crate::{ForwardingRule, RuleSource};

/// Empty: any source.
type Sources = BTreeSet<Ipv4Addr>;
/// (interface index, group) -> sources
type Wanted = BTreeMap<(i32, Ipv4Addr), Sources>;

const V3_ROUTERS: Ipv4Addr = Ipv4Addr::new(224, 0, 0, 22);
const ALL_ROUTERS: Ipv4Addr = Ipv4Addr::new(224, 0, 0, 2);
/// The kernel's default igmp_max_memberships
const GROUPS_PER_SOCKET: usize = 20;
/// The kernel's default igmp_max_msf
const MAX_SOURCES: usize = 10;
/// Group records in one report, for an MTU of 1500 and no sources
const RECORDS: usize = 180;

fn setsockopt<T>(fd: RawFd, level: i32, name: i32, value: &T) -> Result<()> {
    // SAFETY: the kernel only reads `value`, and its size is passed.
    let r = unsafe {
        libc::setsockopt(
            fd,
            level,
            name,
            value as *const T as *const libc::c_void,
            std::mem::size_of::<T>() as libc::socklen_t,
        )
    };
    anyhow::ensure!(r == 0, "{}", std::io::Error::last_os_error());
    Ok(())
}

fn wanted(rules: &HashMap<String, ForwardingRule>) -> Wanted {
    let mut index: HashMap<&str, i32> = HashMap::new();
    let mut any = BTreeSet::new();
    let mut want = Wanted::new();
    for r in rules.values() {
        if r.source != RuleSource::Static || !r.input_group.is_multicast() {
            continue;
        }
        let i = *index
            .entry(&r.input_interface)
            .or_insert_with(|| sh::get_interface_index(&r.input_interface).unwrap_or(0));
        if i == 0 {
            continue;
        }
        let key = (i, r.input_group);
        let sources = want.entry(key).or_default();
        match r.input_source {
            Some(s) => {
                sources.insert(s);
            }
            None => {
                any.insert(key);
            }
        }
    }
    for (key, sources) in want.iter_mut() {
        if any.contains(key) || sources.len() > MAX_SOURCES {
            sources.clear();
        }
    }
    want
}

pub async fn run(rules: Arc<Mutex<HashMap<String, ForwardingRule>>>) {
    let mode = std::env::var("MCR_JOIN").unwrap_or_default();
    let mut kernel = Kernel::default();
    let mut own = Own::default();
    let mut have = Wanted::new();
    let mut tick = tokio::time::interval(Duration::from_millis(100));
    let mut n = 0u32;
    loop {
        tick.tick().await;
        if n.is_multiple_of(5) {
            let want = wanted(&rules.lock().unwrap());
            if want != have {
                let t = Instant::now();
                let r = match mode.as_str() {
                    "kernel" => kernel.set(&have, &want),
                    "own" => own.set(&have, &want),
                    _ => return,
                };
                eprintln!(
                    "[join] {mode}: {} groups in {:?}: {r:?}",
                    want.len(),
                    t.elapsed()
                );
                have = want;
            }
        }
        n = n.wrapping_add(1);
        if mode == "own" {
            own.poll(&have);
        }
    }
}

// ---- kernel memberships

#[derive(Default)]
struct Kernel {
    sockets: Vec<(OwnedFd, usize)>,
    at: HashMap<(i32, Ipv4Addr), usize>,
}

#[repr(C)]
struct GroupSourceReq {
    interface: u32,
    _pad: u32,
    group: [u8; 128],
    source: [u8; 128],
}

fn storage(a: Ipv4Addr) -> [u8; 128] {
    let mut b = [0; 128];
    b[..2].copy_from_slice(&(libc::AF_INET as u16).to_ne_bytes());
    b[4..8].copy_from_slice(&a.octets());
    b
}

const MCAST_JOIN_SOURCE_GROUP: i32 = 46;

impl Kernel {
    fn set(&mut self, have: &Wanted, want: &Wanted) -> Result<()> {
        for ((i, g), s) in have {
            if want.get(&(*i, *g)) == Some(s) {
                continue;
            }
            if let Some(n) = self.at.remove(&(*i, *g)) {
                let m = libc::ip_mreqn {
                    imr_multiaddr: libc::in_addr {
                        s_addr: u32::from(*g).to_be(),
                    },
                    imr_address: libc::in_addr { s_addr: 0 },
                    imr_ifindex: *i,
                };
                // Fails when the interface is gone; the kernel dropped it then.
                let _ = setsockopt(
                    self.sockets[n].0.as_raw_fd(),
                    libc::IPPROTO_IP,
                    libc::IP_DROP_MEMBERSHIP,
                    &m,
                );
                self.sockets[n].1 -= 1;
            }
        }
        for ((i, g), s) in want {
            if have.get(&(*i, *g)) == Some(s) {
                continue;
            }
            let n = match self
                .sockets
                .iter()
                .rposition(|(_, used)| *used < GROUPS_PER_SOCKET)
            {
                Some(n) => n,
                None => {
                    // SAFETY: a plain socket call; the result is checked.
                    let fd = unsafe {
                        libc::socket(libc::AF_INET, libc::SOCK_DGRAM | libc::SOCK_CLOEXEC, 0)
                    };
                    anyhow::ensure!(fd >= 0, "{}", std::io::Error::last_os_error());
                    // SAFETY: `fd` is new and owned by nothing else.
                    self.sockets.push((unsafe { OwnedFd::from_raw_fd(fd) }, 0));
                    self.sockets.len() - 1
                }
            };
            let fd = self.sockets[n].0.as_raw_fd();
            if s.is_empty() {
                sh::join_multicast_group(fd, *g, *i)?;
            } else {
                for source in s {
                    let req = GroupSourceReq {
                        interface: *i as u32,
                        _pad: 0,
                        group: storage(*g),
                        source: storage(*source),
                    };
                    setsockopt(fd, libc::IPPROTO_IP, MCAST_JOIN_SOURCE_GROUP, &req)?;
                }
            }
            self.sockets[n].1 += 1;
            self.at.insert((*i, *g), n);
        }
        Ok(())
    }
}

// ---- MCR as the IGMP host

#[derive(Default)]
struct Own {
    links: HashMap<i32, Link>,
}

struct Link {
    fd: OwnedFd,
    name: String,
    /// 3 unless an older querier was heard; until when
    version: (u8, Instant),
    /// Unsolicited reports to repeat
    changes: Vec<(Instant, Ipv4Addr, Change)>,
    /// Answers to queries
    answers: BTreeMap<Ipv4Addr, Instant>,
}

#[derive(Clone)]
enum Change {
    Join(Sources),
    Leave(Sources),
}

fn csum(b: &[u8]) -> u16 {
    let mut s: u32 = b
        .chunks(2)
        .map(|c| u32::from(c[0]) << 8 | u32::from(*c.get(1).unwrap_or(&0)))
        .sum();
    while s > 0xffff {
        s = (s & 0xffff) + (s >> 16);
    }
    !(s as u16)
}

fn spread(max: Duration) -> Duration {
    use std::hash::{BuildHasher, RandomState};
    let r = RandomState::new().hash_one(0) % 1000;
    max.mul_f64(r as f64 / 1000.0)
}

impl Link {
    fn open(index: i32) -> Result<Self> {
        // Protocol 0 until the filter is on: nothing unfiltered is queued.
        let fd = sh::create_packet_socket(libc::SOCK_DGRAM, 0, SocketFlags::cloexec_nonblock())?;
        let i = |code, k, jt, jf| libc::sock_filter { code, jt, jf, k };
        // IPv4 protocol 2 and message type 0x11 (query)
        crate::worker::tap_filter::attach(
            fd.as_raw_fd(),
            &[
                i(0x30, 9, 0, 0),
                i(0x15, 2, 0, 4),
                i(0xb1, 0, 0, 0),
                i(0x50, 0, 0, 0),
                i(0x15, 0x11, 0, 1),
                i(0x06, 0xffff, 0, 0),
                i(0x06, 0, 0, 0),
            ],
        )?;
        let a = Self::address(index, Ipv4Addr::UNSPECIFIED);
        // SAFETY: `a` is a valid sockaddr_ll and its size is passed.
        let r = unsafe {
            libc::bind(
                fd.as_raw_fd(),
                &a as *const _ as *const libc::sockaddr,
                std::mem::size_of_val(&a) as u32,
            )
        };
        anyhow::ensure!(r == 0, "{}", std::io::Error::last_os_error());
        Ok(Self {
            fd,
            name: super::protocol_state::interface_name_from_index(index).unwrap_or_default(),
            version: (3, Instant::now()),
            changes: vec![],
            answers: BTreeMap::new(),
        })
    }

    fn address(index: i32, to: Ipv4Addr) -> libc::sockaddr_ll {
        let o = to.octets();
        libc::sockaddr_ll {
            sll_family: libc::AF_PACKET as u16,
            sll_protocol: (libc::ETH_P_IP as u16).to_be(),
            sll_ifindex: index,
            sll_hatype: 0,
            sll_pkttype: 0,
            sll_halen: 6,
            sll_addr: [1, 0, 0x5e, o[1] & 127, o[2], o[3], 0, 0],
        }
    }

    /// Only the address filter of the interface: no IGMP, no local delivery.
    fn filter(&self, index: i32, group: Ipv4Addr, add: bool) -> Result<()> {
        let a = Self::address(index, group);
        let m = libc::packet_mreq {
            mr_ifindex: index,
            mr_type: libc::PACKET_MR_MULTICAST as u16,
            mr_alen: 6,
            mr_address: a.sll_addr,
        };
        let name = if add {
            libc::PACKET_ADD_MEMBERSHIP
        } else {
            libc::PACKET_DROP_MEMBERSHIP
        };
        setsockopt(self.fd.as_raw_fd(), libc::SOL_PACKET, name, &m)
    }

    fn send(&self, index: i32, to: Ipv4Addr, mut igmp: Vec<u8>) {
        let c = csum(&igmp).to_be_bytes();
        igmp[2..4].copy_from_slice(&c);
        let from = super::get_interface_ipv4(&self.name).unwrap_or(Ipv4Addr::UNSPECIFIED);
        let mut p = super::protocol_state::build_ip_packet(from, to, 2, &igmp);
        let c = csum(&p[..24]).to_be_bytes();
        p[10..12].copy_from_slice(&c);
        let a = Self::address(index, to);
        // SAFETY: `p` and `a` outlive the call and their sizes are passed.
        unsafe {
            libc::sendto(
                self.fd.as_raw_fd(),
                p.as_ptr().cast(),
                p.len(),
                0,
                &a as *const _ as *const libc::sockaddr,
                std::mem::size_of_val(&a) as u32,
            )
        };
    }

    fn report(&self, index: i32, records: &[(u8, Ipv4Addr, Sources)]) {
        for part in records.chunks(RECORDS) {
            let mut m = vec![0x22, 0, 0, 0, 0, 0];
            m.extend((part.len() as u16).to_be_bytes());
            for (kind, group, sources) in part {
                m.extend([*kind, 0]);
                m.extend((sources.len() as u16).to_be_bytes());
                m.extend(group.octets());
                sources.iter().for_each(|s| m.extend(s.octets()));
            }
            self.send(index, V3_ROUTERS, m);
        }
    }

    fn old(&self, index: i32, kind: u8, group: Ipv4Addr) {
        let mut m = vec![kind, 0, 0, 0];
        m.extend(group.octets());
        self.send(index, if kind == 0x17 { ALL_ROUTERS } else { group }, m);
    }

    fn read_queries(&mut self, index: i32, have: &Wanted) {
        let mut b = [0u8; 2048];
        loop {
            // SAFETY: the kernel writes at most `b.len()` bytes to `b`.
            let n = unsafe { libc::recv(self.fd.as_raw_fd(), b.as_mut_ptr().cast(), b.len(), 0) };
            if n <= 0 {
                return;
            }
            let p = &b[..n as usize];
            let (hl, total) = (
                usize::from(p[0] & 15) * 4,
                usize::from(u16::from_be_bytes([p[2], p[3]])),
            );
            let Some(q) = p.get(hl..total).filter(|q| q.len() >= 8 && csum(q) == 0) else {
                continue;
            };
            let now = Instant::now();
            let old = now + Duration::from_secs(260);
            if q.len() < 12 {
                self.version = (if q[1] == 0 { 1 } else { 2 }, old);
            }
            let max = Duration::from_millis(100)
                * match (q.len() < 12, q[1]) {
                    (true, 0) => 100,
                    (false, c) if c >= 128 => u32::from(c & 15 | 16) << ((c >> 4 & 7) + 3),
                    (_, c) => u32::from(c),
                };
            // The tick takes up to 100 ms of it.
            let max = max.saturating_sub(Duration::from_millis(150));
            let group = Ipv4Addr::new(q[4], q[5], q[6], q[7]);
            let one = now + spread(max);
            for (i, g) in have.keys().filter(|(i, _)| *i == index) {
                debug_assert_eq!(*i, index);
                if group.is_unspecified() || group == *g {
                    let at = if self.version.0 == 3 {
                        one
                    } else {
                        now + spread(max)
                    };
                    let e = self.answers.entry(*g).or_insert(at);
                    *e = at.min(*e);
                }
            }
        }
    }

    fn send_due(&mut self, index: i32, have: &Wanted) {
        let now = Instant::now();
        if self.version.0 != 3 && now > self.version.1 {
            self.version.0 = 3;
        }
        let mut records = vec![];
        let (due, rest) = std::mem::take(&mut self.changes)
            .into_iter()
            .partition(|(t, ..)| *t <= now);
        self.changes = rest;
        for (_, group, change) in due {
            match (self.version.0, change) {
                // CHANGE_TO_EXCLUDE, ALLOW, CHANGE_TO_INCLUDE, BLOCK
                (3, Change::Join(s)) => records.push((if s.is_empty() { 4 } else { 5 }, group, s)),
                (3, Change::Leave(s)) => records.push((if s.is_empty() { 3 } else { 6 }, group, s)),
                (2, Change::Join(_)) => self.old(index, 0x16, group),
                (2, Change::Leave(_)) => self.old(index, 0x17, group),
                (_, Change::Join(_)) => self.old(index, 0x12, group),
                (_, Change::Leave(_)) => {}
            }
        }
        let due: Vec<_> = self
            .answers
            .iter()
            .filter(|(_, t)| **t <= now)
            .map(|(g, _)| *g)
            .collect();
        for g in due {
            self.answers.remove(&g);
            let Some(s) = have.get(&(index, g)) else {
                continue;
            };
            match self.version.0 {
                // MODE_IS_EXCLUDE, MODE_IS_INCLUDE
                3 => records.push((if s.is_empty() { 2 } else { 1 }, g, s.clone())),
                2 => self.old(index, 0x16, g),
                _ => self.old(index, 0x12, g),
            }
        }
        self.report(index, &records);
    }
}

impl Own {
    fn set(&mut self, have: &Wanted, want: &Wanted) -> Result<()> {
        let now = Instant::now();
        let twice = |l: &mut Link, g, c: Change| {
            l.changes.push((now, g, c.clone()));
            l.changes.push((now + spread(Duration::from_secs(1)), g, c));
        };
        for ((i, g), s) in have {
            if want.get(&(*i, *g)) == Some(s) {
                continue;
            }
            if let Some(l) = self.links.get_mut(i) {
                let _ = l.filter(*i, *g, false);
                l.changes.retain(|(_, group, _)| group != g);
                twice(l, *g, Change::Leave(s.clone()));
            }
        }
        for ((i, g), s) in want {
            if have.get(&(*i, *g)) == Some(s) {
                continue;
            }
            let l = match self.links.entry(*i) {
                std::collections::hash_map::Entry::Occupied(l) => l.into_mut(),
                std::collections::hash_map::Entry::Vacant(v) => v.insert(Link::open(*i)?),
            };
            l.filter(*i, *g, true)?;
            twice(l, *g, Change::Join(s.clone()));
        }
        Ok(())
    }

    fn poll(&mut self, have: &Wanted) {
        for (i, l) in &mut self.links {
            l.read_queries(*i, have);
            l.send_due(*i, have);
        }
    }
}
