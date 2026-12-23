// SPDX-License-Identifier: Apache-2.0 OR MIT
//! Reassembly of fragmented UDP and ESP datagrams before relay.
//!
//! A sender or a tunnel whose MTU is below a datagram fragments it. Only the
//! first fragment holds the UDP or ESP header, so a rule cannot match the
//! others, and Republish cannot send them: it writes new headers. Without
//! reassembly every such datagram is lost here.
//!
//! The worker offers only fragments whose addresses a rule names: buffering
//! traffic no rule wants would spend memory on nothing. The table is bounded
//! in datagrams, in fragments of one datagram and in time. An overlapping or
//! inconsistent fragment discards the datagram, as Linux does (RFC 791 §3.2
//! leaves overlap handling to the receiver); a second copy of a fragment is
//! ignored.
//!
//! The kernel could do this for the capture socket
//! (`PACKET_FANOUT_FLAG_DEFRAG`), but its table is shared by the whole
//! network namespace, keeps an incomplete datagram for 30 s and refuses new
//! ones when it is full, and the result must fit in one slot of the receive
//! ring.

use std::collections::HashMap;
use std::net::Ipv4Addr;
use std::time::{Duration, Instant};

use super::packet_parser::{calculate_ip_checksum, parse_packet_any_l2};

/// Datagrams held at once. The fragments of one datagram arrive back to
/// back, so a handful is the working set, and when the table is full the
/// oldest, which has most likely lost a fragment, makes room. The bound is
/// what a flood can cost.
pub const MAX_PENDING: usize = 64;

/// Fragments of one datagram: enough for the longest datagram (65535 bytes)
/// at an MTU of 576. Each fragment is compared with those already held.
pub const MAX_FRAGMENTS: usize = 128;

/// How long a datagram may wait for its remaining fragments. They leave the
/// sender together; one still missing after this was lost.
pub const REASSEMBLY_TIMEOUT: Duration = Duration::from_secs(2);

/// How often the whole table is searched for datagrams that timed out.
const SWEEP_INTERVAL: Duration = Duration::from_millis(250);

const IP_PROTO_UDP: u8 = 17;
const IP_PROTO_ESP: u8 = 50;
const MF: u16 = 0x2000;

/// What RFC 791 §3.2 says fragments of one datagram share: source,
/// destination, protocol and identification.
type Key = (Ipv4Addr, Ipv4Addr, u8, u16);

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
    /// Not reassembled: neither UDP nor ESP, malformed, a second copy,
    /// overlapping or inconsistent, or the complete datagram is corrupt.
    Dropped,
}

#[derive(Default)]
pub struct Reassembler {
    pending: HashMap<Key, Pending>,
    last_sweep: Option<Instant>,
    /// Datagrams discarded for a timeout or to make room.
    pub expired: u64,
    /// Fragments discarded, for any reason, since `take_dropped`.
    dropped: u64,
}

impl Reassembler {
    /// Offer a captured fragment whose IPv4 header starts at `l2_len`.
    pub fn offer(&mut self, packet: &[u8], l2_len: usize, now: Instant) -> Offer {
        let offer = self.hold(packet, l2_len, now);
        if offer == Offer::Dropped {
            self.dropped += 1;
        }
        offer
    }

    fn hold(&mut self, packet: &[u8], l2_len: usize, now: Instant) -> Offer {
        self.sweep(now);
        let Some(ip) = packet.get(l2_len..) else {
            return Offer::Dropped;
        };
        if ip.len() < 20 || ip[0] >> 4 != 4 || !matches!(ip[9], IP_PROTO_UDP | IP_PROTO_ESP) {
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
            ip[9],
            u16::from_be_bytes([ip[4], ip[5]]),
        );
        match self.pending.get(&key) {
            // An older datagram that had the same identification.
            Some(p) if p.timed_out(now) => self.expire(&key),
            None if self.pending.len() >= MAX_PENDING => {
                let oldest = self.pending.iter().min_by_key(|(_, p)| p.first_seen);
                if let Some(oldest) = oldest.map(|(k, _)| *k) {
                    self.expire(&oldest);
                }
            }
            _ => {}
        }
        let p = self.pending.entry(key).or_insert_with(|| Pending {
            first_seen: now,
            head: None,
            pieces: Vec::new(),
            total: None,
        });
        if p.pieces.iter().any(|(o, b)| *o == offset && b == payload) {
            return Offer::Dropped;
        }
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
        let too_many = p.pieces.len() >= MAX_FRAGMENTS;
        if overlaps || past_end || too_many || end > usize::from(u16::MAX) - ihl {
            self.discard(&key);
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
        let fragments = p.pieces.len() as u64;
        match p.join(l2_len, total) {
            Some(whole) => Offer::Complete(whole),
            None => {
                self.dropped += fragments - 1; // `offer` counts this one
                Offer::Dropped
            }
        }
    }

    /// Discard the datagrams that timed out, at most once per
    /// `SWEEP_INTERVAL`.
    pub fn sweep(&mut self, now: Instant) {
        let due = |last| now.duration_since(last) >= SWEEP_INTERVAL;
        if self.pending.is_empty() || !self.last_sweep.is_none_or(due) {
            return;
        }
        self.last_sweep = Some(now);
        let timed_out: Vec<Key> = self
            .pending
            .iter()
            .filter(|(_, p)| p.timed_out(now))
            .map(|(k, _)| *k)
            .collect();
        for key in timed_out {
            self.expire(&key);
        }
    }

    fn expire(&mut self, key: &Key) {
        self.discard(key);
        self.expired += 1;
    }

    fn discard(&mut self, key: &Key) {
        if let Some(p) = self.pending.remove(key) {
            self.dropped += p.pieces.len() as u64;
        }
    }

    pub fn pending(&self) -> usize {
        self.pending.len()
    }

    /// Fragments discarded since the last call.
    pub fn take_dropped(&mut self) -> u64 {
        std::mem::take(&mut self.dropped)
    }
}

impl Pending {
    fn timed_out(&self, now: Instant) -> bool {
        now.duration_since(self.first_seen) >= REASSEMBLY_TIMEOUT
    }

    /// The datagram, from all its pieces, which hold `total` bytes. None if
    /// it is too long for its header, or its UDP checksum is wrong. A UDP
    /// output writes a new checksum, so a datagram joined from fragments of
    /// two (an identification used again too soon, RFC 4963) would
    /// otherwise leave here looking correct.
    fn join(self, l2_len: usize, total: usize) -> Option<Vec<u8>> {
        let mut whole = self.head?;
        let mut pieces = self.pieces;
        pieces.sort_unstable_by_key(|(o, _)| *o);
        // The size check of each fragment uses its own header, and the
        // header of the first one can be longer.
        let ip_len = u16::try_from(whole.len() - l2_len + total).ok()?;
        let iph = &mut whole[l2_len..];
        iph[2..4].copy_from_slice(&ip_len.to_be_bytes());
        iph[6..8].copy_from_slice(&0u16.to_be_bytes());
        iph[10..12].copy_from_slice(&[0, 0]);
        let sum = calculate_ip_checksum(iph);
        iph[10..12].copy_from_slice(&sum.to_be_bytes());
        let udp = iph[9] == IP_PROTO_UDP;
        whole.reserve_exact(total);
        for (_, b) in pieces {
            whole.extend_from_slice(&b);
        }
        if udp && parse_packet_any_l2(&whole, true, l2_len).is_err() {
            return None;
        }
        Some(whole)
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
        let mut r = Reassembler::default();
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
        let mut r = Reassembler::default();
        let now = Instant::now();
        assert_eq!(r.offer(&first, 0, now), Offer::Held);
        assert_eq!(r.offer(&last, 0, now), Offer::Dropped);
    }

    #[test]
    fn fragments_reassemble_in_either_order_and_behind_an_l2_header() {
        let (a, b) = split();
        let l2 = [0xaau8; 14];
        let framed = |f: &[u8]| [&l2[..], f].concat();
        let mut r = Reassembler::default();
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
        let mut r = Reassembler::default();
        let now = Instant::now();
        assert_eq!(r.offer(&frag(7, MF, &w[..24]), 0, now), Offer::Held);
        assert_eq!(r.offer(&frag(7, 16 / 8, &w[16..]), 0, now), Offer::Dropped);
        assert_eq!(r.pending(), 0);
    }

    #[test]
    fn a_datagram_missing_a_fragment_expires() {
        let (a, _) = split();
        let mut r = Reassembler::default();
        let now = Instant::now();
        assert_eq!(r.offer(&a, 0, now), Offer::Held);
        let later = now + REASSEMBLY_TIMEOUT;
        assert_eq!(r.offer(&frag(8, MF, &whole()[..24]), 0, later), Offer::Held);
        assert_eq!((r.pending(), r.expired), (1, 1));
    }

    #[test]
    fn the_table_is_bounded_by_evicting_the_oldest() {
        let mut r = Reassembler::default();
        let now = Instant::now();
        for id in 0..=MAX_PENDING as u16 {
            let t = now + Duration::from_millis(u64::from(id));
            assert_eq!(r.offer(&frag(id, MF, &whole()[..24]), 0, t), Offer::Held);
        }
        assert_eq!((r.pending(), r.expired), (MAX_PENDING, 1));
    }

    /// A UDP datagram of 24 bytes with a valid checksum, which each test
    /// splits at 16.
    fn udp_split(id: u16) -> (Vec<u8>, Vec<u8>) {
        let mut udp = vec![0x13, 0x88, 0x13, 0x89, 0, 24, 0, 0];
        udp.extend_from_slice(&[0x5a; 16]);
        // Pseudo-header (RFC 768): 10.0.0.1, 10.0.0.2, 17, 24.
        let words = [0x0a00, 1, 0x0a00, 2, 17, 24];
        let mut sum: u32 = words.iter().sum();
        sum += udp
            .chunks(2)
            .map(|w| u32::from(u16::from_be_bytes([w[0], w[1]])))
            .sum::<u32>();
        let sum = !((sum & 0xffff) + (sum >> 16)) as u16;
        udp[6..8].copy_from_slice(&sum.to_be_bytes());
        let as_udp = |mut p: Vec<u8>| {
            p[9] = IP_PROTO_UDP;
            p[10..12].copy_from_slice(&[0, 0]);
            let sum = calculate_ip_checksum(&p[..20]);
            p[10..12].copy_from_slice(&sum.to_be_bytes());
            p
        };
        (
            as_udp(frag(id, MF, &udp[..16])),
            as_udp(frag(id, 16 / 8, &udp[16..])),
        )
    }

    #[test]
    fn a_udp_datagram_is_reassembled() {
        let (a, b) = udp_split(7);
        let mut r = Reassembler::default();
        let now = Instant::now();
        assert_eq!(r.offer(&b, 0, now), Offer::Held);
        let Offer::Complete(whole) = r.offer(&a, 0, now) else {
            panic!("not complete");
        };
        assert_eq!(whole[20..], [&a[20..], &b[20..]].concat());
        assert_eq!(r.take_dropped(), 0);
    }

    /// Two datagrams can have the same addresses and identification if their
    /// protocols differ (RFC 791 §3.2).
    #[test]
    fn a_udp_and_an_esp_datagram_with_one_identification_are_kept_apart() {
        let (udp_a, udp_b) = udp_split(7);
        let (esp_a, esp_b) = split();
        let mut r = Reassembler::default();
        let now = Instant::now();
        assert_eq!(r.offer(&udp_a, 0, now), Offer::Held);
        assert_eq!(r.offer(&esp_a, 0, now), Offer::Held);
        assert!(matches!(r.offer(&udp_b, 0, now), Offer::Complete(_)));
        assert!(matches!(r.offer(&esp_b, 0, now), Offer::Complete(_)));
    }

    /// The halves of two datagrams that used one identification.
    #[test]
    fn a_udp_datagram_with_a_wrong_checksum_is_dropped() {
        let (a, mut b) = udp_split(7);
        b[20] ^= 1;
        let mut r = Reassembler::default();
        let now = Instant::now();
        assert_eq!(r.offer(&a, 0, now), Offer::Held);
        assert_eq!(r.offer(&b, 0, now), Offer::Dropped);
        assert_eq!((r.pending(), r.take_dropped()), (0, 2));
    }

    /// A network can deliver a packet two times.
    #[test]
    fn a_second_copy_of_a_fragment_does_not_discard_the_datagram() {
        let (a, b) = split();
        let mut r = Reassembler::default();
        let now = Instant::now();
        assert_eq!(r.offer(&a, 0, now), Offer::Held);
        assert_eq!(r.offer(&a, 0, now), Offer::Dropped);
        assert!(matches!(r.offer(&b, 0, now), Offer::Complete(_)));
        assert_eq!(r.take_dropped(), 1);
    }

    /// After a loss, the half that remains must not join with a later
    /// datagram that uses its identification again.
    #[test]
    fn a_late_fragment_does_not_join_a_datagram_that_timed_out() {
        let (a, b) = split();
        let mut r = Reassembler::default();
        let start = Instant::now();
        // Sweeps the table just before `a` times out.
        assert_eq!(r.offer(&a, 0, start), Offer::Held);
        r.sweep(start + REASSEMBLY_TIMEOUT - Duration::from_millis(1));
        assert_eq!(r.pending(), 1);
        assert_eq!(r.offer(&b, 0, start + REASSEMBLY_TIMEOUT), Offer::Held);
        assert_eq!((r.expired, r.take_dropped()), (1, 1));
    }

    #[test]
    fn a_datagram_in_too_many_fragments_is_dropped() {
        let mut r = Reassembler::default();
        let now = Instant::now();
        for i in 0..MAX_FRAGMENTS as u16 {
            assert_eq!(r.offer(&frag(7, MF | i, &[0; 8]), 0, now), Offer::Held);
        }
        let next = frag(7, MF | MAX_FRAGMENTS as u16, &[0; 8]);
        assert_eq!(r.offer(&next, 0, now), Offer::Dropped);
        assert_eq!(r.pending(), 0);
        assert_eq!(r.take_dropped(), MAX_FRAGMENTS as u64 + 1);
    }

    /// Incomplete datagrams that fill the table make room for a feed: its
    /// fragments arrive together, so they are the newest.
    #[test]
    fn a_flood_of_incomplete_datagrams_does_not_stop_a_feed() {
        let mut r = Reassembler::default();
        let start = Instant::now();
        let mut complete = 0;
        for i in 0..1000u16 {
            let now = start + Duration::from_micros(u64::from(i) * 100);
            for flood in 0..20 {
                let id = 10_000 + i * 20 + flood;
                r.offer(&frag(id, MF, &whole()[..24]), 0, now);
            }
            let (a, b) = udp_split(i);
            r.offer(&a, 0, now);
            complete += u32::from(matches!(r.offer(&b, 0, now), Offer::Complete(_)));
        }
        assert_eq!(complete, 1000);
        assert_eq!(r.pending(), MAX_PENDING - 1, "the flood fills the rest");
    }

    #[test]
    fn a_fragment_of_another_protocol_is_not_held() {
        let mut p = split().0;
        p[9] = 6; // TCP
        let mut r = Reassembler::default();
        assert_eq!(r.offer(&p, 0, Instant::now()), Offer::Dropped);
        assert_eq!(r.pending(), 0);
    }
}
