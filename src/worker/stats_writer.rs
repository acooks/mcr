// SPDX-License-Identifier: Apache-2.0 OR MIT
//! Non-blocking writer for a worker's stats pipe.
//!
//! The worker reports its counters to the supervisor as one JSON line per
//! interval. The write runs inside the forwarding loop, so it must never wait
//! for the reader: the pipe is non-blocking, and a report that does not fit is
//! held until the next interval instead of blocking.
//!
//! The reader must only ever see whole lines. A report the pipe took part of
//! is finished before anything else is written; one it took none of is
//! replaced by the next, newer report. The counters are cumulative, so a
//! replaced report loses freshness, not counts.

use std::fs::File;
use std::io::{ErrorKind, Write};
use std::os::fd::AsFd;

use nix::fcntl::{fcntl, FcntlArg, OFlag};

pub struct StatsWriter {
    pipe: File,
    /// Bytes of the line being written; empty when nothing is pending.
    pending: Vec<u8>,
    /// Whether the pipe has taken any of `pending`.
    started: bool,
}

impl StatsWriter {
    /// Wrap `pipe`, switching it to non-blocking writes.
    pub fn new(pipe: File) -> std::io::Result<Self> {
        let flags = OFlag::from_bits_truncate(fcntl(pipe.as_fd(), FcntlArg::F_GETFL)?);
        fcntl(pipe.as_fd(), FcntlArg::F_SETFL(flags | OFlag::O_NONBLOCK))?;
        Ok(Self {
            pipe,
            pending: Vec::new(),
            started: false,
        })
    }

    /// Queue `line` (without its newline) and write what the pipe will take.
    /// Returns the number of reports not delivered: a pending report this one
    /// replaced, or this one, if a partly written report is still pending,
    /// or a report lost to a write error.
    pub fn push(&mut self, line: &str) -> u64 {
        let mut lost = 0;
        if self.started {
            lost += 1;
        } else {
            if !self.pending.is_empty() {
                lost += 1;
            }
            self.pending.clear();
            self.pending.extend_from_slice(line.as_bytes());
            self.pending.push(b'\n');
        }
        lost + self.drain()
    }

    /// Write as much of the pending line as the pipe takes without waiting.
    /// Returns 1 if the pending report was lost to a write error.
    pub fn drain(&mut self) -> u64 {
        while !self.pending.is_empty() {
            match self.pipe.write(&self.pending) {
                Ok(0) => break,
                Ok(n) => {
                    self.pending.drain(..n);
                    self.started = !self.pending.is_empty();
                }
                Err(e) if e.kind() == ErrorKind::WouldBlock => break,
                Err(e) if e.kind() == ErrorKind::Interrupted => continue,
                Err(_) => {
                    self.pending.clear();
                    self.started = false;
                    return 1;
                }
            }
        }
        0
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Read;

    fn pipe() -> (File, File) {
        let (r, w) = nix::unistd::pipe2(OFlag::O_CLOEXEC).unwrap();
        (File::from(r), File::from(w))
    }

    fn read_all(r: &mut File) -> String {
        let flags = OFlag::from_bits_truncate(fcntl(r.as_fd(), FcntlArg::F_GETFL).unwrap());
        fcntl(r.as_fd(), FcntlArg::F_SETFL(flags | OFlag::O_NONBLOCK)).unwrap();
        let mut out = Vec::new();
        let mut buf = [0u8; 65536];
        loop {
            match r.read(&mut buf) {
                Ok(0) => break,
                Ok(n) => out.extend_from_slice(&buf[..n]),
                Err(_) => break,
            }
        }
        String::from_utf8(out).unwrap()
    }

    fn report(i: usize) -> String {
        // About 5 KiB: larger than PIPE_BUF, so the pipe can take part of one.
        format!(r#"{{"seq":{i},"pad":"{}"}}"#, "x".repeat(5000))
    }

    /// Given a reader that never reads, pushes return at once and every
    /// report is either delivered or counted lost; what the reader then
    /// finds is whole lines only.
    ///
    /// Authority: pipe(7): a pipe holds 65536 bytes by default, and a
    /// non-blocking write to a full pipe fails EAGAIN rather than waiting.
    #[test]
    fn a_full_pipe_never_blocks_and_never_splits_a_line() {
        let (mut r, w) = pipe();
        let mut writer = StatsWriter::new(w).unwrap();
        const PUSHED: usize = 100;
        let mut lost = 0;
        for i in 0..PUSHED {
            lost += writer.push(&report(i));
        }
        assert!(lost > 0, "a 64 KiB pipe took 100 reports of 5 KiB");

        // The reader comes back: finish the pending line, then read.
        let mut text = read_all(&mut r);
        writer.drain();
        text.push_str(&read_all(&mut r));
        let lines: Vec<&str> = text.lines().collect();
        for line in &lines {
            serde_json::from_str::<serde_json::Value>(line).expect("a whole JSON line");
        }
        assert!(text.ends_with('\n'), "the last line is unfinished");
        assert_eq!(lines.len() as u64 + lost, PUSHED as u64);
    }

    /// Once the reader drains the pipe, the next report goes through whole.
    #[test]
    fn a_report_after_the_reader_returns_is_delivered() {
        let (mut r, w) = pipe();
        let mut writer = StatsWriter::new(w).unwrap();
        for i in 0..100 {
            writer.push(&report(i));
        }
        let _ = read_all(&mut r);
        writer.drain();
        let _ = read_all(&mut r);
        assert_eq!(writer.push(r#"{"seq":"last"}"#), 0);
        assert_eq!(read_all(&mut r), "{\"seq\":\"last\"}\n");
    }
}
