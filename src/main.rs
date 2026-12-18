// SPDX-License-Identifier: Apache-2.0 OR MIT
use anyhow::{Context, Result};
use clap::Parser;
use multicast_relay::{config::Config, supervisor, worker, Args, Command};
use std::collections::HashMap;
use std::sync::{Arc, Mutex};

/// Log a message, using JSON format if enabled
macro_rules! log_info {
    ($json:expr, $facility:expr, $($arg:tt)*) => {
        if $json {
            let msg = format!($($arg)*);
            let log_msg = serde_json::json!({
                "timestamp": multicast_relay::logging::rfc3339_utc(),
                "level": "Info",
                "facility": $facility,
                "message": msg,
            });
            eprintln!("{}", log_msg);
        } else {
            eprintln!($($arg)*);
        }
    };
}

macro_rules! log_error {
    ($json:expr, $facility:expr, $($arg:tt)*) => {
        if $json {
            let msg = format!($($arg)*);
            let log_msg = serde_json::json!({
                "timestamp": multicast_relay::logging::rfc3339_utc(),
                "level": "Error",
                "facility": $facility,
                "message": msg,
            });
            eprintln!("{}", log_msg);
        } else {
            eprintln!($($arg)*);
        }
    };
}

fn main() -> Result<()> {
    let args = Args::parse();
    let log_json = args.log_json;

    match args.command {
        Command::Supervisor {
            config: config_path,
            control_socket_path,
            interface,
            num_workers,
        } => {
            // Load and validate config file if provided
            let startup_config = if let Some(ref path) = config_path {
                let config = Config::load_from_file(path)
                    .with_context(|| format!("Failed to load config from {:?}", path))?;
                config
                    .validate()
                    .with_context(|| format!("Invalid config in {:?}", path))?;
                // Propagate multicast TTL to worker processes via environment variable
                if let Some(ttl) = config.multicast_ttl {
                    std::env::set_var("MCR_MULTICAST_TTL", ttl.to_string());
                }
                log_info!(
                    log_json,
                    "Supervisor",
                    "[Supervisor] Loaded config from {:?} ({} rules)",
                    path,
                    config.rules.len()
                );
                Some(config)
            } else {
                None
            };

            // Determine which interface to use:
            // - If config provided with rules, use first input interface from config
            // - Otherwise, use CLI --interface (default: lo)
            let effective_interface = if let Some(ref config) = startup_config {
                if let Some(first_rule) = config.rules.first() {
                    first_rule.input.interface.clone()
                } else {
                    interface.clone()
                }
            } else {
                interface.clone()
            };
            // Pre-populate master_rules from config if provided
            let master_rules: Arc<Mutex<HashMap<String, multicast_relay::ForwardingRule>>> =
                if let Some(ref config) = startup_config {
                    let rules: HashMap<_, _> = config
                        .to_forwarding_rules()
                        .into_iter()
                        .map(|r| (r.rule_id.clone(), r))
                        .collect();
                    Arc::new(Mutex::new(rules))
                } else {
                    Arc::new(Mutex::new(HashMap::new()))
                };

            // Create oneshot channel for graceful shutdown
            let (shutdown_tx, shutdown_rx) = tokio::sync::oneshot::channel();

            // The supervisor runs in a tuned tokio runtime: the
            // blocking pool is capped (the 512-thread default x 2 MiB
            // stacks reserves ~1 GiB of address space), and glibc is
            // held to 2 malloc arenas: one arena per thread reserved
            // hundreds of MiB for a working set of a few MiB.
            // SAFETY: mallopt is not async-signal-safe; called once on
            // the main thread before the runtime spawns any threads.
            // glibc-only: bionic's allocator has no mallopt / M_ARENA_MAX.
            #[cfg(target_env = "gnu")]
            unsafe {
                libc::mallopt(libc::M_ARENA_MAX, 2);
            }
            let runtime = tokio::runtime::Builder::new_multi_thread()
                .enable_all()
                .max_blocking_threads(32)
                .build()?;
            runtime.block_on(async {
                // Set up SIGTERM handler for graceful shutdown
                let mut sigterm = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
                    .expect("Failed to install SIGTERM handler");
                let mut sigint = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::interrupt())
                    .expect("Failed to install SIGINT handler");
                // The default action for SIGHUP ends the process. The
                // supervisor has no reload, so it only logs the signal.
                let mut sighup = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::hangup())
                    .expect("Failed to install SIGHUP handler");

                // Spawn a task to handle signals and trigger shutdown
                tokio::spawn(async move {
                    loop {
                        tokio::select! {
                            _ = sigterm.recv() => {
                                log_info!(log_json, "Supervisor", "[Supervisor] Received SIGTERM, initiating graceful shutdown");
                                break;
                            }
                            _ = sigint.recv() => {
                                log_info!(log_json, "Supervisor", "[Supervisor] Received SIGINT, initiating graceful shutdown");
                                break;
                            }
                            _ = sighup.recv() => {
                                log_info!(log_json, "Supervisor", "[Supervisor] Received SIGHUP, ignored: mcrd does not reload its configuration. Use 'mcrctl config load'");
                            }
                        }
                    }
                    // Send shutdown signal to supervisor
                    let _ = shutdown_tx.send(());
                });

                // Run supervisor - it will exit when shutdown_rx is triggered
                let result = supervisor::run(
                    &effective_interface,
                    control_socket_path,
                    master_rules,
                    num_workers,
                    startup_config,
                    config_path.clone(),
                    shutdown_rx,
                )
                .await;

                if let Err(e) = result {
                    log_error!(log_json, "Supervisor", "[Supervisor] Error: {}", e);
                    std::process::exit(1);
                }

                // Give workers a brief moment to flush final logs
                tokio::time::sleep(tokio::time::Duration::from_millis(500)).await;

                log_info!(log_json, "Supervisor", "[Supervisor] Shutdown complete");
            });
        }
        Command::Worker {
            data_plane,
            core_id,
            pin_cpu,
            input_interface_name,
            input_group,
            input_port,
            output_group,
            output_port,
            output_interface,
            reporting_interval,
            fanout_group_id,
        } => {
            // All workers are now data plane workers
            let _ = data_plane; // Silence unused variable warning

            // Get parent process ID (supervisor PID) for shared memory paths
            let supervisor_pid = std::os::unix::process::parent_id();

            let config = multicast_relay::DataPlaneConfig {
                supervisor_pid,
                core_id,
                pin_cpu,
                input_interface_name,
                input_group,
                input_port,
                output_group,
                output_port,
                output_interface,
                reporting_interval: reporting_interval.unwrap_or(1),
                fanout_group_id,
            };
            // Worker uses single-threaded tokio runtime for FD receiving,
            // then runs the data plane loop (io_uring waits, plain socket I/O).
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .expect("Failed to create tokio runtime");
            runtime.block_on(async {
                let result = worker::run_data_plane(config, worker::DefaultWorkerLifecycle).await;
                // The worker's lines reach stderr through a queue that never
                // waits for stderr's reader; this one does not wait either,
                // so a worker exiting to re-bind exits even when its stderr
                // is not being read.
                if let Err(e) = &result {
                    let msg = format!("Data Plane worker process failed: {e}");
                    multicast_relay::logging::stderr_line(if log_json {
                        serde_json::json!({
                            "timestamp": multicast_relay::logging::rfc3339_utc(),
                            "level": "Error",
                            "facility": "DataPlane",
                            "message": msg,
                        })
                        .to_string()
                    } else {
                        msg
                    });
                }
                multicast_relay::logging::flush_stderr_lines(std::time::Duration::from_millis(500));
                if result.is_err() {
                    std::process::exit(1);
                }
            });
        }
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    #[test]
    fn test_arg_parsing() {
        let args = Args::parse_from(["mcrd", "supervisor"]);
        assert_eq!(
            args.command,
            Command::Supervisor {
                config: None,
                control_socket_path: PathBuf::from("/tmp/mcrd_control.sock"),
                interface: "lo".to_string(),
                num_workers: None,
            }
        );

        let args = Args::parse_from([
            "mcrd",
            "worker",
            "--data-plane",
            "--core-id",
            "0",
            "--input-interface-name",
            "eth0",
            "--input-group",
            "224.0.0.1",
            "--input-port",
            "5000",
            "--output-group",
            "224.0.0.2",
            "--output-port",
            "5001",
            "--output-interface",
            "eth1",
            "--reporting-interval",
            "5",
        ]);
        assert_eq!(
            args.command,
            Command::Worker {
                data_plane: true,
                core_id: Some(0),
                pin_cpu: false,
                input_interface_name: Some("eth0".to_string()),
                input_group: Some("224.0.0.1".parse().unwrap()),
                input_port: Some(5000),
                output_group: Some("224.0.0.2".parse().unwrap()),
                output_port: Some(5001),
                output_interface: Some("eth1".to_string()),
                reporting_interval: Some(5),
                fanout_group_id: None,
            }
        );

        let args = Args::parse_from(["mcrd", "worker"]);
        assert_eq!(
            args.command,
            Command::Worker {
                data_plane: false,
                core_id: None,
                pin_cpu: false,
                input_interface_name: None,
                input_group: None,
                input_port: None,
                output_group: None,
                output_port: None,
                output_interface: None,
                reporting_interval: None,
                fanout_group_id: None,
            }
        );
    }
}
