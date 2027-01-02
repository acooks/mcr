// SPDX-License-Identifier: Apache-2.0 OR MIT
//! Shared validation utilities for configuration and runtime checks.
//!
//! This module centralizes validation logic that was previously duplicated
//! across `config.rs` and `command_handler.rs`.

use std::net::Ipv4Addr;

/// Maximum interface name length (Linux IFNAMSIZ - 1)
pub const MAX_INTERFACE_NAME_LEN: usize = 15;

/// The largest command that the supervisor sends to a worker, in bytes. The
/// supervisor does not send a larger one, and a worker that gets one exits.
pub const MAX_COMMAND_LEN: usize = 8 * 1024 * 1024;

/// The largest number of rules that a worker holds.
pub const MAX_RULES: usize = 10_000;

/// Result type for validation functions
pub type ValidationResult = Result<(), String>;

/// Check that the workers can take `rules`.
///
/// A worker holds all rules of its input interface and gets them in one
/// `SyncRules` command, so both limits apply to each input interface.
pub fn check_rule_set<'a>(
    rules: impl IntoIterator<Item = &'a crate::ForwardingRule>,
) -> ValidationResult {
    // More than the length of `{"SyncRules":[]}`
    const ENVELOPE: usize = 64;

    let mut interfaces: std::collections::BTreeMap<&str, (usize, usize)> = Default::default();
    for rule in rules {
        let json = serde_json::to_vec(rule).map_err(|e| e.to_string())?;
        let (count, bytes) = interfaces.entry(&rule.input_interface).or_default();
        *count += 1;
        *bytes += json.len() + 1; // and a comma
    }
    for (interface, (count, bytes)) in interfaces {
        if count > MAX_RULES {
            return Err(format!(
                "{count} rules for input interface {interface}: the maximum is {MAX_RULES} rules"
            ));
        }
        if bytes + ENVELOPE > MAX_COMMAND_LEN {
            return Err(format!(
                "the {count} rules for input interface {interface} are too large: \
                 {bytes} bytes, the maximum is {MAX_COMMAND_LEN}. Use fewer rules or outputs"
            ));
        }
    }
    Ok(())
}

/// Check a TTL that an operator sets. The TTLs in `COPY_TTLS` count the relays
/// of a copy (ADR 006), so the next MCR would not relay all of these packets.
pub fn validate_ttl(ttl: u8, context: &str) -> ValidationResult {
    if crate::COPY_TTLS.contains(&ttl) {
        let (first, last) = (crate::COPY_TTLS.start(), crate::COPY_TTLS.end());
        return Err(format!(
            "invalid TTL {ttl} in {context}: {first} to {last} are for the copies of PIM"
        ));
    }
    Ok(())
}

/// Check if an IPv4 address is a valid unicast address.
///
/// Returns `false` for multicast, broadcast, and unspecified (0.0.0.0) addresses.
#[inline]
pub fn is_valid_unicast(addr: Ipv4Addr) -> bool {
    !addr.is_multicast() && !addr.is_broadcast() && !addr.is_unspecified()
}

/// Validate that an IPv4 address is a valid unicast address.
///
/// # Arguments
/// * `addr` - The address to validate
/// * `context` - Description of what this address represents (e.g., "router_id", "peer address")
///
/// # Returns
/// * `Ok(())` if the address is valid unicast
/// * `Err(reason)` if the address is multicast, broadcast, or unspecified
pub fn validate_unicast_address(addr: Ipv4Addr, context: &str) -> ValidationResult {
    if is_valid_unicast(addr) {
        Ok(())
    } else {
        Err(format!(
            "{} must be a valid unicast address, got {}",
            context, addr
        ))
    }
}

/// Whether an IPv4 multicast address is in the `224.0.0.0/24` Local Network
/// Control Block (RFC 5771) — the link-scope, never-forwardable range.
#[inline]
pub fn is_local_control_block(addr: Ipv4Addr) -> bool {
    let o = addr.octets();
    o[0] == 224 && o[1] == 0 && o[2] == 0
}

/// Validate that a multicast group is forwardable, i.e. NOT in the
/// `224.0.0.0/24` Local Network Control Block.
///
/// Link-local protocols use that block (RFC 5771 §4: OSPF on `224.0.0.5`,
/// PIM on `224.0.0.13`, mDNS on `224.0.0.251`) and a router must never forward
/// it off-segment. Rejecting a control-block group at the authoritative rule-accept
/// path makes such a forwarding rule *unrepresentable* — the structural relay
/// guard `mcrctl` (a client) cannot bypass. The range is narrowed to the `/24`,
/// not the `224.0.0.0/4` multicast blanket, because MCR legitimately forwards
/// `239.x` data.
///
/// # Returns
/// * `Ok(())` if the group is forwardable (outside `224.0.0.0/24`)
/// * `Err(reason)` if the group is in the Local Network Control Block
pub fn validate_forwardable_group(addr: Ipv4Addr, context: &str) -> ValidationResult {
    if is_local_control_block(addr) {
        Err(format!(
            "{} {} is in the 224.0.0.0/24 Local Network Control Block, which is \
             never forwardable (RFC 5771 §4)",
            context, addr
        ))
    } else {
        Ok(())
    }
}

/// Validate an interface name according to Linux kernel rules.
///
/// # Rules
/// - Must not be empty
/// - Must not exceed 15 characters (IFNAMSIZ - 1)
/// - Must contain only alphanumeric characters, dash, underscore, or dot
/// - Must not start with a digit, dash, or dot
///
/// # Returns
/// * `Ok(())` if the name is valid
/// * `Err(reason)` describing the validation failure
pub fn validate_interface_name(name: &str) -> ValidationResult {
    // Must not be empty
    if name.is_empty() {
        return Err("interface name cannot be empty".to_string());
    }

    // Must not exceed IFNAMSIZ - 1 (15 chars)
    if name.len() > MAX_INTERFACE_NAME_LEN {
        return Err(format!(
            "interface name '{}' exceeds maximum length of {} characters",
            name, MAX_INTERFACE_NAME_LEN
        ));
    }

    // Must contain only valid characters
    for (i, c) in name.chars().enumerate() {
        if !c.is_ascii_alphanumeric() && c != '-' && c != '_' && c != '.' {
            return Err(format!(
                "interface name '{}' contains invalid character '{}' at position {}; \
                only alphanumeric, dash, underscore, and dot are allowed",
                name, c, i
            ));
        }
    }

    // Must not start with a digit, dash, or dot
    if let Some(first) = name.chars().next() {
        if first.is_ascii_digit() {
            return Err(format!(
                "interface name '{}' cannot start with a digit",
                name
            ));
        }
        if first == '-' || first == '.' {
            return Err(format!(
                "interface name '{}' cannot start with '{}'; must start with alphanumeric or underscore",
                name, first
            ));
        }
    }

    Ok(())
}

/// Validate a port number.
///
/// Port 0 is rejected as it typically indicates a configuration error.
///
/// # Arguments
/// * `port` - The port number to validate
/// * `context` - Description of what this port represents (e.g., "input_port")
///
/// # Returns
/// * `Ok(())` if the port is valid (1-65535)
/// * `Err(reason)` if the port is 0
pub fn validate_port(port: u16, context: &str) -> ValidationResult {
    if port == 0 {
        return Err(format!(
            "{} cannot be 0; valid port range is 1-65535",
            context
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `count` rules for `interface`, each with `outputs` outputs.
    fn rules(interface: &str, count: usize, outputs: usize) -> Vec<crate::ForwardingRule> {
        let rule: crate::ForwardingRule = serde_json::from_value(serde_json::json!({
            "rule_id": "0123456789abcdef",
            "input_interface": interface, "input_group": "239.1.1.1", "input_port": 5000,
            "outputs": vec![serde_json::json!({
                "interface": "eth1", "group": "239.2.2.2", "port": 5001
            }); outputs],
        }))
        .unwrap();
        vec![rule; count]
    }

    /// The limits apply to each input interface, because a worker gets the
    /// rules of one interface.
    #[test]
    fn the_number_of_rules_is_limited_for_each_interface() {
        let mut set = rules("eth0", MAX_RULES, 1);
        set.extend(rules("eth2", MAX_RULES, 1));
        assert_eq!(check_rule_set(&set), Ok(()));

        set.extend(rules("eth2", 1, 1));
        let refused = check_rule_set(&set).unwrap_err();
        assert!(
            refused.contains("10001 rules for input interface eth2"),
            "{refused}"
        );
    }

    /// The largest rule set that passes the check fits in one command, and
    /// the check does not refuse sets that are much smaller.
    #[test]
    fn a_rule_set_that_passes_fits_in_one_command() {
        let largest = (1..)
            .take_while(|n| check_rule_set(&rules("eth0", 50 * n, 100)).is_ok())
            .last()
            .unwrap();
        let set = rules("eth0", 50 * largest, 100);
        let command = serde_json::to_vec(&crate::RelayCommand::SyncRules(set)).unwrap();
        assert!(command.len() <= MAX_COMMAND_LEN);
        assert!(command.len() > MAX_COMMAND_LEN * 9 / 10);
    }

    // --- is_valid_unicast tests ---

    #[test]
    fn test_unicast_addresses() {
        assert!(is_valid_unicast("10.0.0.1".parse().unwrap()));
        assert!(is_valid_unicast("192.168.1.1".parse().unwrap()));
        assert!(is_valid_unicast("1.2.3.4".parse().unwrap()));
    }

    #[test]
    fn test_multicast_addresses() {
        assert!(!is_valid_unicast("224.0.0.1".parse().unwrap()));
        assert!(!is_valid_unicast("239.255.255.255".parse().unwrap()));
    }

    #[test]
    fn test_broadcast_address() {
        assert!(!is_valid_unicast("255.255.255.255".parse().unwrap()));
    }

    // --- control-block (RFC 5771 §4) tests ---

    #[test]
    fn test_is_local_control_block() {
        // In 224.0.0.0/24: link-local protocol groups and the block's edges.
        assert!(is_local_control_block("224.0.0.5".parse().unwrap())); // OSPF
        assert!(is_local_control_block("224.0.0.13".parse().unwrap())); // PIM
        assert!(is_local_control_block("224.0.0.251".parse().unwrap())); // mDNS
        assert!(is_local_control_block("224.0.0.0".parse().unwrap()));
        assert!(is_local_control_block("224.0.0.255".parse().unwrap()));
        // Outside /24: routable multicast MCR legitimately forwards.
        assert!(!is_local_control_block("224.0.1.0".parse().unwrap()));
        assert!(!is_local_control_block("239.1.1.1".parse().unwrap()));
        assert!(!is_local_control_block("239.255.77.1".parse().unwrap()));
    }

    #[test]
    fn test_validate_forwardable_group_rejects_control_block() {
        // A control-block group is rejected as an input or output group.
        assert!(validate_forwardable_group("224.0.0.5".parse().unwrap(), "input_group").is_err());
        let err = validate_forwardable_group("224.0.0.251".parse().unwrap(), "output[0].group")
            .unwrap_err();
        assert!(
            err.contains("224.0.0.0/24"),
            "message names the block: {err}"
        );
        assert!(
            err.contains("output[0].group"),
            "message carries context: {err}"
        );
        // Routable 239.x data is forwardable.
        assert!(validate_forwardable_group("239.1.1.1".parse().unwrap(), "input_group").is_ok());
    }

    #[test]
    fn test_unspecified_address() {
        assert!(!is_valid_unicast("0.0.0.0".parse().unwrap()));
    }

    // --- validate_unicast_address tests ---

    #[test]
    fn test_validate_unicast_ok() {
        assert!(validate_unicast_address("10.0.0.1".parse().unwrap(), "router_id").is_ok());
    }

    #[test]
    fn test_validate_unicast_multicast() {
        let result = validate_unicast_address("224.0.0.1".parse().unwrap(), "router_id");
        assert!(result.is_err());
        let err = result.unwrap_err();
        assert!(err.contains("router_id"));
        assert!(err.contains("valid unicast address"));
    }

    // --- validate_interface_name tests ---

    #[test]
    fn test_valid_interface_names() {
        assert!(validate_interface_name("eth0").is_ok());
        assert!(validate_interface_name("lo").is_ok());
        assert!(validate_interface_name("veth-test").is_ok());
        assert!(validate_interface_name("br_lan").is_ok());
        assert!(validate_interface_name("wlan0.1").is_ok());
        assert!(validate_interface_name("_private").is_ok());
    }

    #[test]
    fn test_empty_interface_name() {
        let result = validate_interface_name("");
        assert!(result.is_err());
        assert!(result.unwrap_err().contains("cannot be empty"));
    }

    #[test]
    fn test_interface_name_too_long() {
        let result = validate_interface_name("this_name_is_way_too_long");
        assert!(result.is_err());
        assert!(result.unwrap_err().contains("exceeds maximum length"));
    }

    #[test]
    fn test_interface_name_invalid_chars() {
        let result = validate_interface_name("eth@0");
        assert!(result.is_err());
        assert!(result.unwrap_err().contains("invalid character"));
    }

    #[test]
    fn test_interface_name_starts_with_digit() {
        let result = validate_interface_name("0eth");
        assert!(result.is_err());
        assert!(result.unwrap_err().contains("cannot start with a digit"));
    }

    #[test]
    fn test_interface_name_starts_with_dash() {
        let result = validate_interface_name("-eth0");
        assert!(result.is_err());
        assert!(result.unwrap_err().contains("cannot start with"));
    }

    #[test]
    fn test_interface_name_starts_with_dot() {
        let result = validate_interface_name(".hidden");
        assert!(result.is_err());
        assert!(result.unwrap_err().contains("cannot start with"));
    }

    // --- validate_port tests ---

    #[test]
    fn test_valid_ports() {
        assert!(validate_port(1, "input_port").is_ok());
        assert!(validate_port(80, "input_port").is_ok());
        assert!(validate_port(65535, "input_port").is_ok());
    }

    #[test]
    fn test_port_zero() {
        let result = validate_port(0, "input_port");
        assert!(result.is_err());
        let err = result.unwrap_err();
        assert!(err.contains("input_port"));
        assert!(err.contains("cannot be 0"));
    }
}
