// The cost of one 1300-byte multicast send, with no relay. See send_micro.sh.
// usage: send_micro <raw|udp|hdrincl|packet> <send|syscall|mmsg> <dests> <dev> <src>
//   raw, udp: protocol 50 or UDP sockets bound to <dev>, one for each
//     destination and connected to it; mmsg: one unconnected socket and one
//     sendmmsg for all destinations.
//   hdrincl: raw with IP_HDRINCL. packet: AF_PACKET, as Forward sends.
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <linux/if_packet.h>
#include <linux/perf_event.h>
#include <net/if.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <unistd.h>

#define LEN 1300
#define MAX 64

static void die(const char *what) { perror(what); exit(1); }

static int counter(int event) {
    struct perf_event_attr a = {.type = PERF_TYPE_HARDWARE, .size = sizeof a};
    a.config = event | (4ULL << 32); // the performance cores of a hybrid CPU
    int fd = syscall(SYS_perf_event_open, &a, 0, -1, -1, 0);
    if (fd < 0) {
        a.config = event;
        fd = syscall(SYS_perf_event_open, &a, 0, -1, -1, 0);
    }
    if (fd < 0) die("perf_event_open");
    return fd;
}

int main(int argc, char **argv) {
    if (argc != 6) { fprintf(stderr, "usage: see send_micro.c\n"); return 1; }
    const char *kind = argv[1], *call = argv[2], *dev = argv[4];
    int dests = atoi(argv[3]), sends = 200000 / dests, on = 1, sndbuf = 212992;
    int udp = !strcmp(kind, "udp"), hdr = !strcmp(kind, "hdrincl"), pkt = !strcmp(kind, "packet");
    if (dests < 1 || dests > MAX) return 1;
    static unsigned char buf[MAX][LEN + 34];
    struct sockaddr_in me = {.sin_family = AF_INET}, to[MAX];
    struct mmsghdr msgs[MAX] = {0};
    struct iovec iov[MAX];
    int fd[MAX], len = LEN;
    inet_aton(argv[5], &me.sin_addr);
    for (int i = 0; i < dests; i++) {
        to[i] = (struct sockaddr_in){.sin_family = AF_INET, .sin_port = udp ? htons(5000) : 0};
        to[i].sin_addr.s_addr = htonl(0xEF09090A + i);
        unsigned char *b = buf[i];
        if (pkt) {
            len = LEN + 34;
            b[0] = 1; b[2] = 0x5e; b[12] = 8;
            b += 14;
        }
        if (pkt || hdr) {
            if (hdr) len = LEN + 20;
            b[0] = 0x45; b[2] = (LEN + 20) >> 8; b[3] = (LEN + 20) & 255;
            b[5] = 1; b[6] = 0x40; b[8] = 1; b[9] = 50;
            memcpy(b + 12, &me.sin_addr, 4);
            memcpy(b + 16, &to[i].sin_addr, 4);
        }
        if (pkt) {
            struct sockaddr_ll ll = {.sll_family = AF_PACKET, .sll_ifindex = if_nametoindex(dev)};
            fd[i] = socket(AF_PACKET, SOCK_RAW, 0);
            if (bind(fd[i], (void *)&ll, sizeof ll)) die("bind");
        } else {
            fd[i] = udp ? socket(AF_INET, SOCK_DGRAM, 0) : socket(AF_INET, SOCK_RAW, 50);
            setsockopt(fd[i], IPPROTO_IP, IP_MULTICAST_IF, &me.sin_addr, 4);
            if (setsockopt(fd[i], SOL_SOCKET, SO_BINDTODEVICE, dev, strlen(dev) + 1)) die(dev);
            if (hdr) setsockopt(fd[i], IPPROTO_IP, IP_HDRINCL, &on, sizeof on);
            if (bind(fd[i], (void *)&me, sizeof me)) die("bind");
            if (strcmp(call, "mmsg") && connect(fd[i], (void *)&to[i], sizeof to[i])) die("connect");
        }
        setsockopt(fd[i], SOL_SOCKET, SO_SNDBUF, &sndbuf, sizeof sndbuf);
        iov[i] = (struct iovec){buf[i], len};
        msgs[i].msg_hdr = (struct msghdr){.msg_name = &to[i], .msg_namelen = sizeof to[i],
                                          .msg_iov = &iov[i], .msg_iovlen = 1};
    }
    int cyc = 0, ins = 0;
    long failed = 0;
    for (int n = -2000; n < sends; n++) {
        if (n == 0) { cyc = counter(PERF_COUNT_HW_CPU_CYCLES); ins = counter(PERF_COUNT_HW_INSTRUCTIONS); }
        if (!strcmp(call, "mmsg"))
            failed += syscall(SYS_sendmmsg, fd[0], msgs, (long)dests, (long)MSG_DONTWAIT) != dests;
        else for (int i = 0; i < dests; i++)
            failed += (!strcmp(call, "send")
                ? send(fd[i], buf[i], len, MSG_DONTWAIT)
                : syscall(SYS_sendto, fd[i], buf[i], (long)len, (long)MSG_DONTWAIT, 0L, 0L)) != len;
    }
    long long c = 0, k = 0;
    if (read(cyc, &c, 8) != 8 || read(ins, &k, 8) != 8) die("read counter");
    printf("%-7s %-7s dests=%d cycles=%lld instructions=%lld failed=%ld\n",
           kind, call, dests, c / sends / dests, k / sends / dests, failed);
}
