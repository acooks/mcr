//! Relay on a multishot io_uring poll (Linux 5.13) of the capture socket:
//! each readiness completion drains the socket with non-blocking recvmmsg
//! into fixed buffers, and every copy is sent with a direct send().
//! URING_POLL_SINGLE=1 re-arms a single-shot poll per wakeup (Linux 5.10).
//! usage: pollrelay <in-dev> <in-group> <out-dev> <out-src> <out-group>
use io_uring::{cqueue, opcode, types, IoUring};
use std::net::Ipv4Addr;

const N: usize = 64;
const BUF: usize = 2048;

fn main() {
    let a: Vec<String> = std::env::args().collect();
    let in_dev = &a[1];
    let in_group: Ipv4Addr = a[2].parse().unwrap();
    let out_dev = &a[3];
    let src: Ipv4Addr = a[4].parse().unwrap();
    let out_group: Ipv4Addr = a[5].parse().unwrap();
    let single = std::env::var("URING_POLL_SINGLE").is_ok();
    let fan: u32 = std::env::var("RELAY_FANOUT").map_or(1, |v| v.parse().unwrap());
    unsafe {
        let p = libc::socket(libc::AF_PACKET, libc::SOCK_DGRAM | libc::SOCK_NONBLOCK, (libc::ETH_P_IP as u16).to_be() as i32);
        assert!(p >= 0);
        let v: i32 = std::env::var("RELAY_RCVBUF").map_or(4 << 20, |v| v.parse().unwrap());
        libc::setsockopt(p, libc::SOL_SOCKET, libc::SO_RCVBUFFORCE, &v as *const _ as *const _, 4);
        let name = std::ffi::CString::new(in_dev.as_str()).unwrap();
        let mut sll: libc::sockaddr_ll = std::mem::zeroed();
        sll.sll_family = libc::AF_PACKET as u16;
        sll.sll_protocol = (libc::ETH_P_IP as u16).to_be();
        sll.sll_ifindex = libc::if_nametoindex(name.as_ptr()) as i32;
        assert!(libc::bind(p, &sll as *const _ as *const _, std::mem::size_of_val(&sll) as u32) == 0);
        let mut socks = Vec::new();
        for i in 0..fan {
            let s = libc::socket(libc::AF_INET, libc::SOCK_RAW, 50);
            assert!(s >= 0);
            let v: i32 = 4 << 20;
            libc::setsockopt(s, libc::SOL_SOCKET, libc::SO_SNDBUF, &v as *const _ as *const _, 4);
            let ia = libc::in_addr { s_addr: u32::from(src).to_be() };
            libc::setsockopt(s, libc::IPPROTO_IP, libc::IP_MULTICAST_IF, &ia as *const _ as *const _, 4);
            libc::setsockopt(s, libc::SOL_SOCKET, libc::SO_BINDTODEVICE, out_dev.as_ptr().cast(), out_dev.len() as u32);
            let mut sa: libc::sockaddr_in = std::mem::zeroed();
            sa.sin_family = libc::AF_INET as u16;
            sa.sin_addr.s_addr = (u32::from(out_group) + i).to_be();
            assert!(libc::connect(s, &sa as *const _ as *const _, 16) == 0);
            socks.push(s);
        }
        let mut ring: IoUring = IoUring::new(256).unwrap();
        let arm = |ring: &mut IoUring| {
            let e = opcode::PollAdd::new(types::Fd(p), libc::POLLIN as u32).multi(!single).build().user_data(1);
            ring.submission().push(&e).unwrap();
        };
        arm(&mut ring);
        let mut bufs = vec![[0u8; BUF]; N];
        let mut iov: Vec<libc::iovec> = bufs.iter_mut().map(|b| libc::iovec { iov_base: b.as_mut_ptr().cast(), iov_len: BUF }).collect();
        let mut msgs: Vec<libc::mmsghdr> = (0..N).map(|_| std::mem::zeroed()).collect();
        for i in 0..N {
            msgs[i].msg_hdr.msg_iov = &mut iov[i];
            msgs[i].msg_hdr.msg_iovlen = 1;
        }
        let want = u32::from(in_group).to_be_bytes();
        loop {
            ring.submit_and_wait(1).unwrap();
            let mut rearm = false;
            for c in ring.completion() {
                if !cqueue::more(c.flags()) {
                    rearm = true;
                }
            }
            loop {
                let n = libc::recvmmsg(p, msgs.as_mut_ptr(), N as u32, libc::MSG_DONTWAIT, std::ptr::null_mut());
                if n <= 0 {
                    break;
                }
                for i in 0..n as usize {
                    let len = msgs[i].msg_len as usize;
                    let b = &bufs[i];
                    let ihl = ((b[0] & 0x0f) as usize) * 4;
                    if len < 20 || b[9] != 50 || b[16..20] != want || len <= ihl {
                        continue;
                    }
                    for &s in &socks {
                        libc::send(s, b[ihl..len].as_ptr().cast(), len - ihl, libc::MSG_DONTWAIT);
                    }
                }
                if (n as usize) < N {
                    break;
                }
            }
            if rearm {
                arm(&mut ring);
            }
        }
    }
}
