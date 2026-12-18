//! The relay mcr's data plane is meant to beat: one blocking recv() on an
//! AF_PACKET socket and one send() on a connected raw ESP socket per packet.
//! usage: naive <in-dev> <in-group> <out-dev> <out-src> <out-group>
use std::net::Ipv4Addr;

fn main() {
    let a: Vec<String> = std::env::args().collect();
    let in_dev = &a[1];
    let in_group: Ipv4Addr = a[2].parse().unwrap();
    let out_dev = &a[3];
    let src: Ipv4Addr = a[4].parse().unwrap();
    let out_group: Ipv4Addr = a[5].parse().unwrap();
    unsafe {
        let p = libc::socket(libc::AF_PACKET, libc::SOCK_DGRAM, (libc::ETH_P_IP as u16).to_be() as i32);
        assert!(p >= 0);
        let v: i32 = std::env::var("RELAY_RCVBUF").map_or(4 << 20, |v| v.parse().unwrap());
        libc::setsockopt(p, libc::SOL_SOCKET, libc::SO_RCVBUFFORCE, &v as *const _ as *const _, 4);
        let name = std::ffi::CString::new(in_dev.as_str()).unwrap();
        let mut sll: libc::sockaddr_ll = std::mem::zeroed();
        sll.sll_family = libc::AF_PACKET as u16;
        sll.sll_protocol = (libc::ETH_P_IP as u16).to_be();
        sll.sll_ifindex = libc::if_nametoindex(name.as_ptr()) as i32;
        assert!(libc::bind(p, &sll as *const _ as *const _, std::mem::size_of_val(&sll) as u32) == 0);

        let fan: u32 = std::env::var("RELAY_FANOUT").map_or(1, |v| v.parse().unwrap());
        let mut socks = Vec::new();
        for i in 0..fan {
        let s = libc::socket(libc::AF_INET, libc::SOCK_RAW, 50);
        assert!(s >= 0);
        let ia = libc::in_addr { s_addr: u32::from(src).to_be() };
        libc::setsockopt(s, libc::IPPROTO_IP, libc::IP_MULTICAST_IF, &ia as *const _ as *const _, 4);
        libc::setsockopt(s, libc::SOL_SOCKET, libc::SO_BINDTODEVICE, out_dev.as_ptr().cast(), out_dev.len() as u32);
        let mut sa: libc::sockaddr_in = std::mem::zeroed();
        sa.sin_family = libc::AF_INET as u16;
        sa.sin_addr.s_addr = (u32::from(out_group) + i).to_be();
        assert!(libc::connect(s, &sa as *const _ as *const _, 16) == 0);
        socks.push(s);
        }

        let mut buf = [0u8; 2048];
        let want = u32::from(in_group).to_be_bytes();
        loop {
            let n = libc::recv(p, buf.as_mut_ptr().cast(), buf.len(), 0);
            if n < 20 {
                continue;
            }
            let n = n as usize;
            let ihl = ((buf[0] & 0x0f) as usize) * 4;
            if buf[9] != 50 || buf[16..20] != want || n <= ihl {
                continue;
            }
            for &s in &socks {
                libc::send(s, buf[ihl..n].as_ptr().cast(), n - ihl, 0);
            }
        }
    }
}
