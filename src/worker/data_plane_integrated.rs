// SPDX-License-Identifier: Apache-2.0 OR MIT
//! Integrated Data Plane
//!
//! This module provides the integrated data plane that combines ingress and egress
//! into a complete packet processing pipeline using a lock-free architecture.

use crate::logging::{Facility, Logger};
use crate::worker::{
    unified_loop::{UnifiedConfig, UnifiedDataPlane},
    IngressChannelSet,
};
use crate::DataPlaneConfig;
use anyhow::Result;

/// Run unified single-threaded data plane
///
/// This version eliminates cross-thread communication by handling both
/// ingress and egress in a single thread with one io_uring instance.
pub fn run_unified_data_plane(
    config: DataPlaneConfig,
    ingress_channels: IngressChannelSet,
    logger: Logger,
) -> Result<()> {
    // Extract FDs from channel sets
    let cmd_stream_fd = ingress_channels.cmd_stream_fd;
    let af_packet_fd = ingress_channels.af_packet_fd;
    let decap_listener = ingress_channels.decap_listener;

    // Get interface name (still needed for IP lookups)
    let interface_name = config
        .input_interface_name
        .clone()
        .unwrap_or_else(|| "lo".to_string());

    // Create unified data plane configuration
    let unified_config = UnifiedConfig::default();

    // Create and run unified data plane using the pre-configured AF_PACKET socket
    // from the supervisor (privilege separation - worker doesn't need CAP_NET_RAW)
    let mut unified = UnifiedDataPlane::new_with_socket(
        &interface_name,
        unified_config,
        cmd_stream_fd,
        af_packet_fd,
        logger.clone(),
    )?;
    unified.set_decap_listener(decap_listener);

    logger.debug(Facility::DataPlane, "Event loop starting");

    unified.run()
}
