// SPDX-License-Identifier: Apache-2.0 OR MIT
//! **Version warning of `mcrctl`**
//!
//! Purpose: an operator who uses `mcrctl` with an `mcrd` of another version is
//! told so, and the command, its output and its exit status stay the same.
//!
//! A small server in the test takes the place of `mcrd`, because there is only
//! one version to build. The last test uses the real `mcrd`.

use anyhow::{Context, Result};
use std::io::{Read, Write};
use std::os::unix::net::UnixListener;
use std::path::Path;
use std::process::{Command, Output};
use std::time::Duration;

use crate::common::McrInstance;

const WARNING: &str = "but the running mcrd is";

fn mcrctl(socket: &Path, args: &[&str]) -> Result<Output> {
    Command::new(env!("CARGO_BIN_EXE_mcrctl"))
        .arg("--socket-path")
        .arg(socket)
        .args(args)
        .output()
        .context("Failed to run mcrctl")
}

/// Run `mcrctl list` with a server that gives `version_reply` to `GetVersion`
/// and an empty rule list to the command after it. `None` does not reply to
/// `GetVersion` until the client has gone.
fn list_with_server(version_reply: Option<&'static str>) -> Result<Output> {
    let dir = tempfile::tempdir()?;
    let socket = dir.path().join("mcrd.sock");
    let listener = UnixListener::bind(&socket)?;
    let server = std::thread::spawn(move || -> Result<Vec<String>> {
        let mut commands = Vec::new();
        let mut unanswered = Vec::new();
        for reply in [version_reply, Some(r#"{"Rules":[]}"#)] {
            let (mut stream, _) = listener.accept()?;
            stream.set_read_timeout(Some(Duration::from_secs(10)))?;
            let mut command = String::new();
            stream.read_to_string(&mut command)?;
            commands.push(command);
            match reply {
                Some(reply) => stream.write_all(reply.as_bytes())?,
                None => unanswered.push(stream),
            }
        }
        Ok(commands)
    });

    let output = mcrctl(&socket, &["list"])?;
    let commands = server.join().expect("server thread")?;
    assert_eq!(commands, [r#""GetVersion""#, r#""ListRules""#]);

    // The command must work in every case, with only its reply on stdout.
    assert!(output.status.success(), "{output:?}");
    let reply: serde_json::Value = serde_json::from_slice(&output.stdout)?;
    assert_eq!(reply, serde_json::json!({"Rules": []}));
    Ok(output)
}

#[test]
fn test_warns_about_another_version() -> Result<()> {
    let output = list_with_server(Some(
        r#"{"Version":{"protocol_version":2,"version":"0.0.1"}}"#,
    ))?;
    let stderr = String::from_utf8(output.stderr)?;
    assert!(stderr.contains(WARNING), "{stderr}");
    assert!(stderr.contains("0.0.1"), "{stderr}");
    assert!(stderr.contains(env!("CARGO_PKG_VERSION")), "{stderr}");
    Ok(())
}

/// An `mcrd` from before this check sends only the protocol version.
#[test]
fn test_warns_about_mcrd_that_does_not_report_its_version() -> Result<()> {
    let output = list_with_server(Some(r#"{"Version":{"protocol_version":2}}"#))?;
    let stderr = String::from_utf8(output.stderr)?;
    assert!(stderr.contains(WARNING), "{stderr}");
    Ok(())
}

/// An `mcrd` that does not answer the version query must not stop the command.
#[test]
fn test_command_continues_without_a_version_reply() -> Result<()> {
    let output = list_with_server(None)?;
    assert!(output.stderr.is_empty(), "{output:?}");
    Ok(())
}

#[tokio::test]
async fn test_no_warning_for_the_same_version() -> Result<()> {
    require_root!();
    let mcr = McrInstance::builder().start_async().await?;

    let output = mcrctl(mcr.control_socket(), &["version"])?;
    assert!(output.status.success(), "{output:?}");
    assert!(output.stderr.is_empty(), "{output:?}");
    let reply: serde_json::Value = serde_json::from_slice(&output.stdout)?;
    assert_eq!(reply["Version"]["version"], env!("CARGO_PKG_VERSION"));
    Ok(())
}
