//! Traffic generator for the relay cost harness (see ../../README.md).
//! Sends `count` packets of `size` bytes from a raw socket on BENCH_DEV,
//! paced to BENCH_RATE packets/s (0: as fast as it can) in groups of
//! BENCH_BATCH (default 1, every packet evenly spaced; 64 sends bursts).
//! usage: generator <esp|mcast> send pool 0 <count> <size>
use io_uring::{opcode, types, IoUring};
use std::net::Ipv4Addr;
use std::os::fd::RawFd;
use std::time::Instant;

#[derive(Clone, Copy, PartialEq)]
enum Op {
    Send,
    SendMsgNoCmsg,
    SendMsgTos,
}

#[repr(C)]
struct Msg {
    msg: libc::msghdr,
    iov: libc::iovec,
    control: [u64; 4],
}

fn fill(m: &mut Msg, payload: &[u8], tos: Option<u8>) {
    m.iov = libc::iovec {
        iov_base: payload.as_ptr() as *mut _,
        iov_len: payload.len(),
    };
    m.msg = unsafe { std::mem::zeroed() };
    m.msg.msg_iov = &mut m.iov;
    m.msg.msg_iovlen = 1;
    if let Some(tos) = tos {
        let n = std::mem::size_of::<libc::c_int>() as u32;
        unsafe {
            m.msg.msg_control = m.control.as_mut_ptr().cast();
            m.msg.msg_controllen = libc::CMSG_SPACE(n) as _;
            let c = libc::CMSG_FIRSTHDR(&m.msg);
            (*c).cmsg_level = libc::IPPROTO_IP;
            (*c).cmsg_type = libc::IP_TOS;
            (*c).cmsg_len = libc::CMSG_LEN(n) as _;
            std::ptr::write_unaligned(libc::CMSG_DATA(c).cast::<libc::c_int>(), tos as libc::c_int);
        }
    }
}

fn check(rc: i32, what: &str) {
    if rc < 0 {
        panic!("{what}: {}", std::io::Error::last_os_error());
    }
}

fn setsockopt_int(fd: RawFd, level: i32, name: i32, v: i32, what: &str) {
    let rc = unsafe {
        libc::setsockopt(fd, level, name, &v as *const _ as *const _, 4)
    };
    check(rc, what);
}

fn sockaddr(ip: Ipv4Addr, port: u16) -> libc::sockaddr_in {
    let mut sa: libc::sockaddr_in = unsafe { std::mem::zeroed() };
    sa.sin_family = libc::AF_INET as u16;
    sa.sin_port = port.to_be();
    sa.sin_addr.s_addr = u32::from(ip).to_be();
    sa
}

/// The socket shape mcr's create_raw_esp_socket / create_connected_udp_socket build.
fn socket(kind: &str, src: Ipv4Addr, dst: Ipv4Addr, port: u16, dev: &str) -> RawFd {
    let (ty, proto) = match kind {
        "esp" => (libc::SOCK_RAW, 50),
        _ => (libc::SOCK_DGRAM, libc::IPPROTO_UDP),
    };
    let fd = unsafe { libc::socket(libc::AF_INET, ty, proto) };
    check(fd, "socket");
    setsockopt_int(fd, libc::SOL_SOCKET, libc::SO_SNDBUF, 4 << 20, "SO_SNDBUF");
    if dst.is_multicast() {
        let a = libc::in_addr { s_addr: u32::from(src).to_be() };
        let rc = unsafe {
            libc::setsockopt(fd, libc::IPPROTO_IP, libc::IP_MULTICAST_IF, &a as *const _ as *const _, 4)
        };
        check(rc, "IP_MULTICAST_IF");
        setsockopt_int(fd, libc::IPPROTO_IP, libc::IP_MULTICAST_TTL, 4, "IP_MULTICAST_TTL");
    }
    let rc = unsafe {
        libc::setsockopt(fd, libc::SOL_SOCKET, libc::SO_BINDTODEVICE, dev.as_ptr().cast(), dev.len() as u32)
    };
    check(rc, "SO_BINDTODEVICE");
    let s = sockaddr(src, 0);
    check(unsafe { libc::bind(fd, &s as *const _ as *const _, 16) }, "bind");
    let d = sockaddr(dst, port);
    check(unsafe { libc::connect(fd, &d as *const _ as *const _, 16) }, "connect");
    fd
}

fn cpu_ns() -> u128 {
    let mut ru: libc::rusage = unsafe { std::mem::zeroed() };
    unsafe { libc::getrusage(libc::RUSAGE_SELF, &mut ru) };
    let t = |tv: libc::timeval| tv.tv_sec as u128 * 1_000_000_000 + tv.tv_usec as u128 * 1000;
    t(ru.ru_utime) + t(ru.ru_stime)
}

fn main() {
    let a: Vec<String> = std::env::args().collect();
    let kind = a[1].as_str(); // esp | mcast | ucast
    let op = match a[2].as_str() {
        "send" => Op::Send,
        "sendmsg0" => Op::SendMsgNoCmsg,
        "sendmsg" => Op::SendMsgTos,
        o => panic!("op {o}"),
    };
    let alloc = a[3] == "alloc"; // alloc | pool
    let tos: u8 = a[4].parse().unwrap();
    let count: usize = a[5].parse().unwrap();
    let size: usize = a[6].parse().unwrap();
    let batch: usize = std::env::var("BENCH_BATCH").map_or(1, |v| v.parse().unwrap());

    let env = |k: &str| std::env::var(k).ok();
    let src: Ipv4Addr = env("BENCH_SRC").map_or(Ipv4Addr::new(10, 77, 0, 1), |v| v.parse().unwrap());
    let (dst, port) = match env("BENCH_DST") {
        Some(v) => {
            let (ip, p) = v.split_once(':').unwrap();
            (ip.parse().unwrap(), p.parse().unwrap())
        }
        None => match kind {
            "esp" => (Ipv4Addr::new(239, 1, 2, 3), 0),
            "mcast" => (Ipv4Addr::new(239, 1, 2, 4), 4789),
            "ucast" => (Ipv4Addr::new(10, 77, 0, 2), 45000),
            k => panic!("kind {k}"),
        },
    };
    let dev = env("BENCH_DEV").unwrap_or_else(|| "bench0".into());
    let fd = socket(kind, src, dst, port, &dev);
    if let Some(t) = env("BENCH_SOCK_TOS") {
        setsockopt_int(fd, libc::IPPROTO_IP, libc::IP_TOS, t.parse().unwrap(), "IP_TOS");
    }
    // Paced generator mode: one batch per tick at `rate` packets/s.
    let rate: f64 = env("BENCH_RATE").map_or(0.0, |v| v.parse().unwrap());
    let start = Instant::now();
    let mut payload = vec![0x5au8; size];
    payload[..8].copy_from_slice(&[0, 0, 1, 0, 0, 0, 0, 1]);
    // BENCH_SEQ=1: each packet carries its number (u64, big-endian) in
    // payload bytes 8..16, so latency.py can match it to its copies. A
    // batch completes before the next starts, so a buffer per slot is safe.
    let seq = env("BENCH_SEQ").is_some_and(|v| v != "0");
    let mut payloads: Vec<Vec<u8>> = (0..batch).map(|_| payload.clone()).collect();
    let mut ring = IoUring::new(1024).unwrap();
    let mut pool: Vec<Msg> = (0..batch).map(|_| unsafe { std::mem::zeroed() }).collect();
    let mut boxes: Vec<Box<Msg>> = Vec::with_capacity(batch);
    let cmsg_tos = (op == Op::SendMsgTos).then_some(tos);

    let (mut sent, mut errs, mut first_err) = (0usize, 0usize, 0i32);
    let (w0, c0) = (Instant::now(), cpu_ns());
    while sent < count {
        let n = batch.min(count - sent);
        if rate > 0.0 {
            let due = std::time::Duration::from_secs_f64(sent as f64 / rate);
            while start.elapsed() < due {
                std::hint::spin_loop();
            }
        }
        boxes.clear();
        for i in 0..n {
            if seq {
                payloads[i][8..16].copy_from_slice(&((sent + i) as u64).to_be_bytes());
            }
            let payload = &payloads[i];
            let sqe = match op {
                Op::Send => opcode::Send::new(types::Fd(fd), payload.as_ptr(), payload.len() as u32).build(),
                _ => {
                    let m: *const libc::msghdr = if alloc {
                        let mut b: Box<Msg> = Box::new(unsafe { std::mem::zeroed() });
                        fill(&mut b, &payload, cmsg_tos);
                        boxes.push(b);
                        &boxes.last().unwrap().msg
                    } else {
                        fill(&mut pool[i], &payload, cmsg_tos);
                        &pool[i].msg
                    };
                    opcode::SendMsg::new(types::Fd(fd), m).build()
                }
            };
            unsafe { ring.submission().push(&sqe.user_data(i as u64)).unwrap() };
        }
        ring.submit_and_wait(n).unwrap();
        let mut got = 0;
        while got < n {
            for cqe in ring.completion() {
                got += 1;
                if cqe.result() < 0 {
                    errs += 1;
                    first_err = cqe.result();
                }
            }
            if got < n {
                ring.submit_and_wait(n - got).unwrap();
            }
        }
        sent += n;
    }
    let wall = w0.elapsed().as_nanos();
    let cpu = cpu_ns() - c0;
    println!(
        "{kind:5} {:9} {:5} tos={tos:#04x} size={size:5} n={count} pps={:>9.0} cpu_ns/pkt={:>7.1} wall_ns/pkt={:>7.1} errs={errs} first_err={first_err}",
        a[2],
        a[3],
        count as f64 / (wall as f64 / 1e9),
        cpu as f64 / count as f64,
        wall as f64 / count as f64,
    );
}
