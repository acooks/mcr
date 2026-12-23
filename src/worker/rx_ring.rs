// SPDX-License-Identifier: Apache-2.0 OR MIT
//! A memory-mapped TPACKET_V2 receive ring on the capture socket.
//!
//! The kernel writes each captured frame into a slot of a ring that the
//! worker maps, and marks the slot the worker's. The worker reads the frame
//! where it lies and gives the slot back. No system call reads a packet and
//! no copy to user space is made: against `recvmmsg` into a buffer, this
//! cost 14 to 28% fewer cycles a packet, with no added delay (2026-12
//! measurements, developer_docs/PERFORMANCE_HISTORY.md).
//!
//! TPACKET_V2 hands over every frame as soon as it is written. TPACKET_V3
//! hands over blocks of frames, when a block is full or after a timeout of
//! at least 1 ms; it costs less at steady moderate rates, but holds packets
//! back by up to that timeout, so it is not used.
//!
//! See packet(7) and Documentation/networking/packet_mmap.rst.

use std::os::fd::RawFd;
use std::sync::atomic::{fence, Ordering};

/// `PACKET_VNET_HDR` from linux/if_packet.h. libc defines it for Linux
/// targets but not for Android, whose kernel takes the same value.
const PACKET_VNET_HDR: libc::c_int = 15;

/// `TPACKET_V2` from `enum tpacket_versions`.
const TPACKET_V2: libc::c_int = 1;

/// Bytes in one slot: the slot header, the frame and, with
/// PACKET_VNET_HDR, the virtio_net_hdr before it. A frame too long for the
/// rest is truncated, and the reader reports it.
pub const FRAME_SIZE: usize = 2048;

/// Slots in the ring. 2 MB in all: the same memory as the receive queue it
/// replaces, and about 4 ms of packets at 250k a second.
pub const FRAMES: usize = 1024;

/// Set the SOL_PACKET option `opt` of `fd` to `val`.
fn set_option<T>(fd: RawFd, opt: libc::c_int, val: &T) -> std::io::Result<()> {
    // SAFETY: `val` is a live reference and its size is passed.
    let r = unsafe {
        libc::setsockopt(
            fd,
            libc::SOL_PACKET,
            opt,
            (val as *const T).cast(),
            std::mem::size_of::<T>() as libc::socklen_t,
        )
    };
    if r < 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(())
}

/// Have the kernel put a virtio_net_hdr before each frame of `fd`, an
/// AF_PACKET socket. The kernel refuses it once the socket has a ring.
pub fn enable_vnet_hdr(fd: RawFd) -> std::io::Result<()> {
    let on: libc::c_int = 1;
    set_option(fd, PACKET_VNET_HDR, &on)
}

/// Whether `fd` is an AF_PACKET socket with PACKET_VNET_HDR on.
pub fn has_vnet_hdr(fd: RawFd) -> bool {
    let mut on: libc::c_int = 0;
    let mut len = std::mem::size_of::<libc::c_int>() as libc::socklen_t;
    // SAFETY: `on` and `len` outlive the call, and `len` is the size of `on`.
    let r = unsafe {
        libc::getsockopt(
            fd,
            libc::SOL_PACKET,
            PACKET_VNET_HDR,
            (&mut on as *mut libc::c_int).cast(),
            &mut len,
        )
    };
    r == 0 && on != 0
}

/// A TPACKET_V2 receive ring mapped from an AF_PACKET socket.
pub struct RxRing {
    map: *mut u8,
    len: usize,
    cur: usize,
}

// SAFETY: the mapping is owned by this value and only read through it.
unsafe impl Send for RxRing {}

impl RxRing {
    /// Give `fd`, an AF_PACKET socket, a TPACKET_V2 receive ring of
    /// [`FRAMES`] slots of [`FRAME_SIZE`] bytes; [`RxRing::map`] then maps
    /// it, in this process or in one that `fd` is passed to. A socket with
    /// PACKET_VNET_HDR must have it set before this. Fails if the socket
    /// already has a ring or is not AF_PACKET.
    ///
    /// Call it before the socket is bound. While the kernel makes the ring
    /// (about 10 ms) it takes the socket's protocol away, and an interface
    /// that comes up in that time does not start a bound socket: the socket
    /// then receives nothing until the interface goes down and up again.
    pub fn create(fd: RawFd) -> std::io::Result<()> {
        set_option(fd, libc::PACKET_VERSION, &TPACKET_V2)?;
        // A block is the unit the kernel allocates: one page, or one slot if
        // a slot is larger, so no allocation needs contiguous pages.
        // SAFETY: sysconf has no memory arguments.
        let page = unsafe { libc::sysconf(libc::_SC_PAGESIZE) }.max(1) as usize;
        let block = page.max(FRAME_SIZE);
        let req = libc::tpacket_req {
            tp_block_size: block as u32,
            tp_block_nr: (FRAMES * FRAME_SIZE / block) as u32,
            tp_frame_size: FRAME_SIZE as u32,
            tp_frame_nr: FRAMES as u32,
        };
        set_option(fd, libc::PACKET_RX_RING, &req)
    }

    /// Map the ring that [`RxRing::create`] gave `fd`. Fails if it has none.
    pub fn map(fd: RawFd) -> std::io::Result<Self> {
        let len = FRAMES * FRAME_SIZE;
        // SAFETY: a new mapping at an address the kernel picks; the kernel
        // refuses it unless `fd` has a ring of exactly `len` bytes. It is
        // unmapped only in `drop`.
        let map = unsafe {
            libc::mmap(
                std::ptr::null_mut(),
                len,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_SHARED,
                fd,
                0,
            )
        };
        if map == libc::MAP_FAILED {
            return Err(std::io::Error::last_os_error());
        }
        Ok(Self {
            map: map.cast(),
            len,
            cur: 0,
        })
    }

    fn header(&self) -> *mut libc::tpacket2_hdr {
        // SAFETY: `cur` < FRAMES, and slots fill each block exactly (a block
        // is a whole number of slots), so slot `cur` starts here.
        unsafe { self.map.add(self.cur * FRAME_SIZE).cast() }
    }

    /// Whether the kernel has handed the next slot to the worker.
    pub fn ready(&self) -> bool {
        // SAFETY: the header is inside the mapping; the kernel writes the
        // status word concurrently, so it is read volatile.
        let status = unsafe { std::ptr::addr_of!((*self.header()).tp_status).read_volatile() };
        status & libc::TP_STATUS_USER != 0
    }

    /// Hand up to `max` ready frames to `f(frame, truncated)`, giving each
    /// slot back to the kernel after its call; stop early if `f` returns
    /// false. `vnet` is the length of the virtio_net_hdr the kernel writes
    /// just before each frame (0 without PACKET_VNET_HDR); `frame` starts
    /// with it. Returns how many frames were handed.
    pub fn take(
        &mut self,
        vnet: usize,
        max: usize,
        mut f: impl FnMut(&mut [u8], bool) -> bool,
    ) -> usize {
        let mut n = 0;
        while n < max && self.ready() {
            // The frame was written before the status said so.
            fence(Ordering::Acquire);
            let h = self.header();
            // SAFETY: the slot is the worker's until its status is reset.
            let (len, snap, mac) = unsafe {
                (
                    (*h).tp_len as usize,
                    (*h).tp_snaplen as usize,
                    (*h).tp_mac as usize,
                )
            };
            let more = if mac >= vnet && mac + snap <= FRAME_SIZE {
                // SAFETY: the frame lies inside the slot (checked above), and
                // nothing else touches the slot until its status is reset.
                let frame = unsafe {
                    std::slice::from_raw_parts_mut(h.cast::<u8>().add(mac - vnet), snap + vnet)
                };
                f(frame, snap < len)
            } else {
                // Not a layout the kernel writes; skip the slot.
                true
            };
            // The worker is done with the frame before the kernel may reuse it.
            fence(Ordering::Release);
            // SAFETY: the status word of the slot, inside the mapping.
            unsafe {
                std::ptr::addr_of_mut!((*h).tp_status).write_volatile(libc::TP_STATUS_KERNEL);
            }
            self.cur = (self.cur + 1) % FRAMES;
            n += 1;
            if !more {
                break;
            }
        }
        n
    }
}

impl Drop for RxRing {
    fn drop(&mut self) {
        // SAFETY: unmaps the mapping made in `map`, which nothing else holds.
        unsafe { libc::munmap(self.map.cast(), self.len) };
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::fd::{AsRawFd, FromRawFd};

    /// Given a ring on an AF_PACKET socket bound to the loopback device,
    /// a UDP datagram sent over loopback arrives in the ring, whole, with
    /// its payload where an Ethernet frame puts it.
    ///
    /// Needs CAP_NET_RAW and CAP_SYS_ADMIN for a private network namespace:
    /// `unshare -Urn <test binary> --ignored rx_ring`, or root.
    #[test]
    #[ignore]
    fn a_datagram_on_loopback_arrives_in_the_ring() {
        std::thread::spawn(|| {
            // SAFETY: unshare(2) with a flag constant; this thread only.
            let rc = unsafe { libc::unshare(libc::CLONE_NEWNET) };
            assert_eq!(rc, 0, "unshare: {}", std::io::Error::last_os_error());
            let up = std::process::Command::new("ip")
                .args(["link", "set", "lo", "up"])
                .status()
                .unwrap();
            assert!(up.success());

            // SAFETY: socket(2) with constant arguments.
            let fd = unsafe {
                libc::socket(
                    libc::AF_PACKET,
                    libc::SOCK_RAW | libc::SOCK_CLOEXEC,
                    i32::from((libc::ETH_P_ALL as u16).to_be()),
                )
            };
            assert!(fd >= 0, "AF_PACKET: {}", std::io::Error::last_os_error());
            // SAFETY: the descriptor was just made and nothing else owns it.
            let sock = unsafe { std::os::fd::OwnedFd::from_raw_fd(fd) };
            RxRing::create(sock.as_raw_fd()).expect("ring");
            let mut ring = RxRing::map(sock.as_raw_fd()).expect("map");
            // SAFETY: an all-zero sockaddr_ll is valid.
            let mut addr: libc::sockaddr_ll = unsafe { std::mem::zeroed() };
            addr.sll_family = libc::AF_PACKET as u16;
            addr.sll_protocol = (libc::ETH_P_ALL as u16).to_be();
            addr.sll_ifindex = 1; // lo
                                  // SAFETY: `addr` is a sockaddr_ll of the size passed.
            let r = unsafe {
                libc::bind(
                    sock.as_raw_fd(),
                    (&addr as *const libc::sockaddr_ll).cast(),
                    std::mem::size_of::<libc::sockaddr_ll>() as u32,
                )
            };
            assert_eq!(r, 0, "bind: {}", std::io::Error::last_os_error());

            let rx = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
            let tx = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
            let payload = b"mcr rx ring test payload";
            tx.send_to(payload, rx.local_addr().unwrap()).unwrap();

            let mut found = None;
            for _ in 0..200 {
                ring.take(0, FRAMES, |frame, truncated| {
                    // Ethernet (14) + IPv4 (20) + UDP (8).
                    let at = 42..42 + payload.len();
                    if frame.get(at) == Some(&payload[..]) {
                        found = Some(truncated);
                    }
                    true
                });
                if found.is_some() {
                    break;
                }
                std::thread::sleep(std::time::Duration::from_millis(5));
            }
            assert_eq!(found, Some(false), "the datagram arrives, not truncated");
        })
        .join()
        .unwrap();
    }
}
