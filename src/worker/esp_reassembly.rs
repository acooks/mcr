// SPDX-License-Identifier: Apache-2.0 OR MIT
//! Reassembly of fragmented ESP datagrams before relay.
//!
//! ESP is re-emitted from its header onward: the egress raw socket writes a
//! fresh IP header, so a fragment cannot be relayed as a fragment, and a
//! non-first fragment carries no ESP header at all. A sender whose path MTU
//! is below the ESP datagram fragments it after encryption (RFC 4303 §3.3.5),
//! so without reassembly every such datagram is lost here.
//!
//! Only ESP is reassembled, and only for a destination an ESP rule matches:
//! a UDP fragment past the first carries no port to match on, and buffering
//! traffic no rule wants would spend memory on nothing. The table is bounded
//! in datagrams and in time; overlapping or inconsistent fragments discard
//! the datagram (RFC 791 §3.2 leaves overlap handling to the receiver; Linux
//! drops overlapping IPv4 fragments the same way).

use std::collections::HashMap;
use std::net::Ipv4Addr;
use std::time::{Duration, Instant};

use super::packet_parser::calculate_ip_checksum;

/// Datagrams held at once. An in-tunnel fragment pair arrives back to back,
/// so a handful is the working set; the bound is what a flood can cost.
pub const MAX_PENDING: usize = 64;

/// How long a datagram may wait for its remaining fragments. In-tunnel
/// fragments of one datagram leave the sender together; one still missing
/// after this was lost.
pub const REASSEMBLY_TIMEOUT: Duration = Duration::from_secs(2);

const IP_PROTO_ESP: u8 = 50;
const MF: u16 = 0x2000;

type Key = (Ipv4Addr, Ipv4Addr, u16);

struct Pending {
    first_seen: Instant,
    /// The L2 header and IP header of the offset-0 fragment, once seen.
    head: Option<Vec<u8>>,
    /// (byte offset, bytes) of each fragment's payload.
    pieces: Vec<(usize, Vec<u8>)>,
    /// Payload length, known once the last fragment (MF clear) is seen.
    total: Option<usize>,
}

/// What became of an offered fragment.
#[derive(Debug, PartialEq, Eq)]
pub enum Offer {
    /// Held until the rest arrive.
    Held,
    /// The datagram is complete: the reassembled packet, framed as the
    /// fragments were (same L2 header length), with MF and offset cleared.
    Complete(Vec<u8>),
    /// Not reassembled: not ESP, malformed, overlapping or inconsistent.
    Dropped,
}

#[derive(Default)]
pub struct EspReassembler {
    pending: HashMap<Key, Pending>,
    /// Datagrams discarded for a timeout or to make room.
    pub expired: u64,
}

impl EspReassembler {
    /// Offer a captured fragment whose IPv4 header starts at `l2_len`.
    pub fn offer(&mut self, packet: &[u8], l2_len: usize, now: Instant) -> Offer {
        self.expire(now);
        let Some(ip) = packet.get(l2_len..) else {
            return Offer::Dropped;
        };
        if ip.len() < 20 || ip[0] >> 4 != 4 || ip[9] != IP_PROTO_ESP {
            return Offer::Dropped;
        }
        let ihl = usize::from(ip[0] & 0x0f) * 4;
        let total_len = usize::from(u16::from_be_bytes([ip[2], ip[3]]));
        if ihl < 20 || total_len < ihl || ip.len() < total_len {
            return Offer::Dropped;
        }
        let frag = u16::from_be_bytes([ip[6], ip[7]]);
        let offset = usize::from(frag & 0x1fff) * 8;
        let more = frag & MF != 0;
        let payload = &ip[ihl..total_len];
        // Every fragment but the last carries a multiple of 8 bytes.
        if more && payload.len() % 8 != 0 || payload.is_empty() {
            return Offer::Dropped;
        }
        let key = (
            Ipv4Addr::new(ip[12], ip[13], ip[14], ip[15]),
            Ipv4Addr::new(ip[16], ip[17], ip[18], ip[19]),
            u16::from_be_bytes([ip[4], ip[5]]),
        );
        if !self.pending.contains_key(&key) && self.pending.len() >= MAX_PENDING {
            if let Some(oldest) = self
                .pending
                .iter()
                .min_by_key(|(_, p)| p.first_seen)
                .map(|(k, _)| *k)
            {
                self.pending.remove(&oldest);
                self.expired += 1;
            }
        }
        let p = self.pending.entry(key).or_insert_with(|| Pending {
            first_seen: now,
            head: None,
            pieces: Vec::new(),
            total: None,
        });
        let end = offset + payload.len();
        let overlaps = p
            .pieces
            .iter()
            .any(|(o, b)| offset < o + b.len() && *o < end);
        // Past the known end, a second last fragment, or a last fragment
        // short of a piece already held.
        let past_end = match p.total {
            Some(t) => end > t || !more,
            None => !more && p.pieces.iter().any(|(o, b)| o + b.len() > end),
        };
        if overlaps || past_end || end > usize::from(u16::MAX) - ihl {
            self.pending.remove(&key);
            return Offer::Dropped;
        }
        if !more {
            p.total = Some(end);
        }
        if offset == 0 {
            p.head = Some(packet[..l2_len + ihl].to_vec());
        }
        p.pieces.push((offset, payload.to_vec()));

        let (Some(total), Some(_)) = (p.total, p.head.as_ref()) else {
            return Offer::Held;
        };
        if p.pieces.iter().map(|(_, b)| b.len()).sum::<usize>() != total {
            return Offer::Held;
        }
        let p = self.pending.remove(&key).expect("present");
        let mut head = p.head.expect("checked");
        let mut pieces = p.pieces;
        pieces.sort_by_key(|(o, _)| *o);
        let ip_len = head.len() - l2_len + total;
        // The size check above uses the header of each fragment, and the
        // header of the first one can be longer.
        if ip_len > usize::from(u16::MAX) {
            return Offer::Dropped;
        }
        let iph = &mut head[l2_len..];
        iph[2..4].copy_from_slice(&(ip_len as u16).to_be_bytes());
        iph[6..8].copy_from_slice(&0u16.to_be_bytes());
        iph[10..12].copy_from_slice(&[0, 0]);
        let sum = calculate_ip_checksum(iph);
        iph[10..12].copy_from_slice(&sum.to_be_bytes());
        for (_, b) in pieces {
            head.extend_from_slice(&b);
        }
        Offer::Complete(head)
    }

    fn expire(&mut self, now: Instant) {
        let before = self.pending.len();
        self.pending
            .retain(|_, p| now.duration_since(p.first_seen) < REASSEMBLY_TIMEOUT);
        self.expired += (before - self.pending.len()) as u64;
    }

    pub fn pending(&self) -> usize {
        self.pending.len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// An IPv4 packet (no L2 header) with the given ID, flags/offset word and
    /// payload, protocol ESP, 10.0.0.1 -> 10.0.0.2, valid header checksum.
    fn frag(id: u16, flags_offset: u16, payload: &[u8]) -> Vec<u8> {
        let mut p = vec![0x45, 0];
        p.extend_from_slice(&((20 + payload.len()) as u16).to_be_bytes());
        p.extend_from_slice(&id.to_be_bytes());
        p.extend_from_slice(&flags_offset.to_be_bytes());
        p.extend_from_slice(&[64, IP_PROTO_ESP, 0, 0, 10, 0, 0, 1, 10, 0, 0, 2]);
        let sum = calculate_ip_checksum(&p);
        p[10..12].copy_from_slice(&sum.to_be_bytes());
        p.extend_from_slice(payload);
        p
    }

    /// The datagram the sender fragmented: 40 bytes of ESP, split at 24
    /// (a multiple of 8, RFC 791 §3.1 "fragment offset").
    fn whole() -> Vec<u8> {
        (0u8..40).collect()
    }

    fn split() -> (Vec<u8>, Vec<u8>) {
        let w = whole();
        (frag(7, MF, &w[..24]), frag(7, 24 / 8, &w[24..]))
    }

    #[test]
    fn two_fragments_reassemble_to_the_original_datagram() {
        let (a, b) = split();
        let mut r = EspReassembler::default();
        let now = Instant::now();
        assert_eq!(r.offer(&a, 0, now), Offer::Held);
        let Offer::Complete(p) = r.offer(&b, 0, now) else {
            panic!("not complete");
        };
        assert_eq!(p, frag(7, 0, &whole()));
        assert_eq!(r.pending(), 0);
    }

    /// The first fragment has a 60-byte IP header, and the last one a 20-byte
    /// header. The payload fits behind the short header only.
    #[test]
    fn a_datagram_too_long_for_its_first_header_is_dropped() {
        let total = usize::from(u16::MAX) - 20;
        let split = 32_768;
        let mut first = frag(7, MF, &vec![0; split]);
        first.splice(20..20, [1u8; 40]);
        first[0] = 0x4f;
        let len = first.len() as u16;
        first[2..4].copy_from_slice(&len.to_be_bytes());
        let last = frag(7, (split / 8) as u16, &vec![0; total - split]);
        let mut r = EspReassembler::default();
        let now = Instant::now();
        assert_eq!(r.offer(&first, 0, now), Offer::Held);
        assert_eq!(r.offer(&last, 0, now), Offer::Dropped);
    }

    #[test]
    fn fragments_reassemble_in_either_order_and_behind_an_l2_header() {
        let (a, b) = split();
        let l2 = [0xaau8; 14];
        let framed = |f: &[u8]| [&l2[..], f].concat();
        let mut r = EspReassembler::default();
        let now = Instant::now();
        assert_eq!(r.offer(&framed(&b), 14, now), Offer::Held);
        let Offer::Complete(p) = r.offer(&framed(&a), 14, now) else {
            panic!("not complete");
        };
        assert_eq!(p, framed(&frag(7, 0, &whole())));
    }

    #[test]
    fn an_overlapping_fragment_discards_the_datagram() {
        let w = whole();
        let mut r = EspReassembler::default();
        let now = Instant::now();
        assert_eq!(r.offer(&frag(7, MF, &w[..24]), 0, now), Offer::Held);
        assert_eq!(r.offer(&frag(7, 16 / 8, &w[16..]), 0, now), Offer::Dropped);
        assert_eq!(r.pending(), 0);
    }

    #[test]
    fn a_datagram_missing_a_fragment_expires() {
        let (a, _) = split();
        let mut r = EspReassembler::default();
        let now = Instant::now();
        assert_eq!(r.offer(&a, 0, now), Offer::Held);
        let later = now + REASSEMBLY_TIMEOUT;
        assert_eq!(r.offer(&frag(8, MF, &whole()[..24]), 0, later), Offer::Held);
        assert_eq!((r.pending(), r.expired), (1, 1));
    }

    #[test]
    fn the_table_is_bounded_by_evicting_the_oldest() {
        let mut r = EspReassembler::default();
        let now = Instant::now();
        for id in 0..=MAX_PENDING as u16 {
            let t = now + Duration::from_millis(u64::from(id));
            assert_eq!(r.offer(&frag(id, MF, &whole()[..24]), 0, t), Offer::Held);
        }
        assert_eq!((r.pending(), r.expired), (MAX_PENDING, 1));
    }

    #[test]
    fn a_non_esp_fragment_is_not_held() {
        let mut p = split().0;
        p[9] = 17;
        let mut r = EspReassembler::default();
        assert_eq!(r.offer(&p, 0, Instant::now()), Offer::Dropped);
        assert_eq!(r.pending(), 0);
    }
}
