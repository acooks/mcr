"""Relay delay from a `tcpdump -i any --time-stamp-precision=nano` capture.

usage: python3 latency.py <pcap> <in ifindex> <out ifindex>

Matches each packet the generator sent (outgoing on the input veth) with
the last of its copies the relay sent (outgoing on the output device), by
the number the generator writes with BENCH_SEQ=1, and prints the delay
percentiles in microseconds over the packets seen on both sides. A packet
tcpdump missed on either side is left out; n says how many were matched.
"""
import struct
import sys

path, ifin, ifout = sys.argv[1], int(sys.argv[2]), int(sys.argv[3])
data = open(path, 'rb').read()
magic = struct.unpack_from('<I', data)[0]
assert magic == 0xA1B23C4D, 'needs a nanosecond pcap'
linktype = struct.unpack_from('<I', data, 20)[0]
assert linktype == 276, f'needs LINUX_SLL2 (any device), got {linktype}'
sent, copies = {}, {}
off = 24
while off + 16 <= len(data):
    sec, nsec, incl, _ = struct.unpack_from('<IIII', data, off)
    off += 16
    rec = data[off:off + incl]
    off += incl
    ifindex = struct.unpack_from('>I', rec, 4)[0]
    if rec[10] != 4:  # PACKET_OUTGOING
        continue
    ip = rec[20:]
    payload = ip[(ip[0] & 0x0F) * 4:]
    if len(payload) < 16:
        continue
    n = struct.unpack_from('>Q', payload, 8)[0]
    t = sec * 1_000_000_000 + nsec
    if ifindex == ifin:
        sent[n] = t
    elif ifindex == ifout:
        copies[n] = max(copies.get(n, 0), t)  # the last copy of the packet
d = sorted((copies[n] - t) / 1000 for n, t in sent.items() if n in copies)
if not d:
    print(f'lat=none sent={len(sent)} copies={len(copies)}')
    sys.exit(0)
q = lambda p: d[min(len(d) - 1, int(p * len(d)))]
print(f'lat_us p50={q(0.5):.1f} p90={q(0.9):.1f} p99={q(0.99):.1f} p999={q(0.999):.1f} '
      f'max={d[-1]:.1f} n={len(d)} of {len(sent)}')
