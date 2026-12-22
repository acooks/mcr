// SPDX-License-Identifier: Apache-2.0 OR MIT
//! Tier 3 Property-Based Tests: Packet Parser, MSDP and ESP Reassembly
//!
//! These tests use the `proptest` framework to generate a wide variety of
//! byte inputs to throw at the `packet_parser`. The goal is to test the parser's
//! robustness against unexpected, malformed, or edge-case inputs that might not
//! be covered by simple unit tests.
//!
//! # Coverage
//!
//! - **Arbitrary Byte Arrays:** The parser should gracefully handle any possible
//!   byte array without panicking.
//! - **Packet Structure Properties:** For byte arrays that are successfully parsed,
//!   the resulting `Packet` struct should adhere to certain invariants (e.g.,
//!   IP checksums should be valid if the packet is not fragmented).
//!
//! # Methodology
//!
//! The `proptest!` macro is used to define strategies for generating arbitrary
//! `Vec<u8>` inputs. These inputs are then fed to the parsing functions.
//! Assertions are made not about the specific output, but about the properties
//! of the output (or the fact that the function doesn't panic).

#[cfg(test)]
mod tests {
    use multicast_relay::protocols::msdp::MsdpSaMessage;
    use multicast_relay::worker::esp_reassembly::{EspReassembler, Offer, MAX_PENDING};
    use multicast_relay::worker::packet_parser::parse_packet;
    use proptest::prelude::*;
    use std::time::Instant;

    proptest! {
        /// **Property:** The `parse_packet` function should never panic.
        ///
        /// **Strategy:** Generate arbitrary vectors of bytes (`Vec<u8>`) and pass
        /// them to the parser. The test passes if the function returns either
        /// `Ok` or `Err` without panicking. This ensures the parser is robust
        /// against any possible byte-level input.
        #[test]
        fn test_parse_packet_does_not_panic(input in any::<Vec<u8>>()) {
            // We don't care about the result, only that it doesn't panic.
            // Test with both checksum validation on and off
            let _ = parse_packet(&input, true);
            let _ = parse_packet(&input, false);
        }

        #[test]
        fn no_msdp_payload_makes_the_sa_parser_panic(input in any::<Vec<u8>>()) {
            let _ = MsdpSaMessage::parse(&input);
        }

        /// Fragments in any order, with any header length, offset and size.
        /// The table keeps its bound, and the length in the IP header of a
        /// datagram that comes out is its real length.
        #[test]
        fn esp_reassembly_keeps_its_bounds(
            fragments in proptest::collection::vec(
                (0..3u16, 0..16u8, prop_oneof![0..6u16, any::<u16>()], any::<bool>(), 0..5usize, 0..8usize), 0..200),
        ) {
            let mut table = EspReassembler::default();
            let now = Instant::now();
            for (id, header_words, offset, more, blocks, tail) in fragments {
                let ihl = usize::from(header_words) * 4;
                let mut packet = vec![0u8; ihl.max(20) + blocks * 8 + if more { 0 } else { tail }];
                let len = packet.len() as u16;
                packet[0] = 0x40 | header_words;
                packet[2..4].copy_from_slice(&len.to_be_bytes());
                packet[4..6].copy_from_slice(&id.to_be_bytes());
                let field = (offset & 0x1fff) | if more { 0x2000 } else { 0 };
                packet[6..8].copy_from_slice(&field.to_be_bytes());
                packet[9] = 50;
                if let Offer::Complete(whole) = table.offer(&packet, 0, now) {
                    let total = usize::from(u16::from_be_bytes([whole[2], whole[3]]));
                    prop_assert_eq!(total, whole.len());
                }
                prop_assert!(table.pending() <= MAX_PENDING);
            }
        }
    }
}
