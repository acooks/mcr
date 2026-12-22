"""The highest rate that one worker relays with no loss, for one setup, or
its delay at given rates.

usage (root, in a network namespace of its own; campaign.py calls this):
  capacity.py <mcrd> <udp|esp> <IP packet bytes> <fan-out> <republish|route|forward> [rate,rate...]

A generator sends into a veth. mcrd relays each packet to <fan-out> outputs
on dummy devices, where the copies are counted. "route" is Republish with a
multicast route on the output devices. RELAY_CPU and GEN_CPU: default 5, 7.

Without rates: bursts of 64. Rates go up in steps of 5%. A search with
one-second trials finds the highest rate with no loss. That rate must then
have no loss in three trials of two seconds, or the next lower rate is tried.

With rates (esp only): two seconds at each rate, in groups of 4 (one at a time,
the generator does not reach the highest rates), and the delay from a packet on the input veth to its last copy. The last
output has a device of its own, and only this device and the veth are
captured, so the relay pays for one captured copy of each packet. One packet
in 61 is written.

Other programs on the host can cause loss. A trial is discarded and repeated,
whatever its result, if the worker or the generator was ready to run but had
to wait for its CPU for more than WAIT_MS in total, or if a hardware thread
that shares a core with one of them was busy for more than BUSY of the trial.
After TRIES discarded trials in a row, the exit status is 75 (no result).
"""
import json
import os
import re
import struct
import subprocess
import sys
import tempfile
import time

mcrd, proto, size, fan, mode = sys.argv[1], sys.argv[2], int(sys.argv[3]), int(sys.argv[4]), sys.argv[5]
DELAY = [int(x) for x in sys.argv[6].split(',')] if len(sys.argv) > 6 else []
RCPU, GCPU = os.environ.get('RELAY_CPU', '5'), os.environ.get('GEN_CPU', '7')
HERE = os.path.dirname(os.path.abspath(__file__))
WAIT_MS = float(os.environ.get('WAIT_MS', '0.5'))
BUSY = float(os.environ.get('BUSY', '0.1'))
TRIES = int(os.environ.get('TRIES', '12'))
RATES = [round(50_000 * 1.05 ** k) for k in range(80)]  # 50k to 2.36M


def sh(cmd):
    subprocess.run(cmd, shell=True, check=True)


def tx():
    out = subprocess.run(['ip', '-s', '-j', 'link', 'show'], capture_output=True, check=True)
    return sum(d['stats64']['tx']['packets'] for d in json.loads(out.stdout) if d['ifname'].startswith('bench'))


def packets(path):
    """{number of the packet: capture time in ns} of an Ethernet pcap"""
    data = open(path, 'rb').read()
    magic, link = struct.unpack_from('<I', data)[0], struct.unpack_from('<I', data, 20)[0]
    assert (magic, link) == (0xA1B23C4D, 1), 'needs a nanosecond Ethernet pcap'
    out, off = {}, 24
    while off + 16 <= len(data):
        sec, nsec, incl = struct.unpack_from('<III', data, off)
        out[struct.unpack_from('>Q', data, off + 16 + 14 + 20 + 8)[0]] = sec * 10**9 + nsec
        off += 16 + incl
    return out


def siblings(cpu):
    text = open(f'/sys/devices/system/cpu/cpu{cpu}/topology/thread_siblings_list').read()
    out = set()
    for part in text.strip().split(','):
        a, _, b = part.partition('-')
        out |= set(range(int(a), int(b or a) + 1))
    return out - {int(cpu)}


SIBLINGS = siblings(RCPU) | siblings(GCPU)


def waited(pid):
    """ns that the main thread of <pid> was ready to run but had no CPU"""
    return int(open(f'/proc/{pid}/schedstat').read().split()[1])


def sibling_ticks():
    busy = {}
    for f in map(str.split, open('/proc/stat')):
        if f[0][3:].isdigit() and int(f[0][3:]) in SIBLINGS:
            t = list(map(int, f[1:9]))
            busy[f[0]] = sum(t) - t[3] - t[4]
    return busy


def children(pid):
    out = subprocess.run(['pgrep', '-P', str(pid)], capture_output=True, text=True).stdout.split()
    return [p for c in out for p in [int(c), *children(c)]]


# No IPv6: its own multicast would be counted as copies. No checksum offload
# on the sender: a packet from a wire arrives with its checksum complete.
sh('''sysctl -qw net.ipv6.conf.all.disable_ipv6=1 net.ipv6.conf.default.disable_ipv6=1
ip link set lo up
ip link add g0 type veth peer name m0
ip addr add 10.88.0.1/24 dev g0; ip addr add 10.88.0.2/24 dev m0
ethtool -K g0 tx off > /dev/null
ip link set g0 up; ip link set m0 up
ip link add bench0 type dummy; ip addr add 10.77.0.1/24 dev bench0; ip link set bench0 up
ip link add bench1 type dummy; ip addr add 10.78.0.1/24 dev bench1; ip link set bench1 up''')
if mode == 'route':
    sh('ip route add 239.9.9.0/24 dev bench0 metric 10; ip route add 239.9.9.0/24 dev bench1 metric 11')
port = 5000 if proto == 'udp' else 0
rule = {'name': 'r',
        'input': {'interface': 'm0', 'group': '239.1.2.3', 'port': port, 'protocol': proto},
        'outputs': [{'interface': 'bench1' if DELAY and i == fan - 1 else 'bench0', 'group': f'239.9.9.{10 + i}', 'port': 5001} for i in range(fan)]}
if mode == 'forward':
    rule['egress'] = 'forward'

with tempfile.TemporaryDirectory() as tmp:
    os.chmod(tmp, 0o755)
    with open(f'{tmp}/c.json5', 'w') as f:
        json.dump({'pinning': {'m0': [int(RCPU)]}, 'rules': [rule]}, f)
    log = open(f'{tmp}/log', 'w+')
    relay = subprocess.Popen([mcrd, 'supervisor', '--config', f'{tmp}/c.json5', '--interface', 'm0',
                              '--num-workers', '1', '--control-socket-path', f'{tmp}/s.sock'],
                             stdout=log, stderr=log, env={**os.environ, 'MCR_STATS_INTERVAL_MS': '60000'})

    discarded = 0

    def trial(rate, seconds, run=None):
        """(packets/s sent, copies lost) of a trial that nothing disturbed"""
        global discarded
        for _ in range(TRIES):
            w0, b0, t0 = waited(worker), sibling_ticks(), time.monotonic()
            pps, lost, gen_wait = run(rate) if run else send(rate, seconds)
            w1, b1, t1 = waited(worker), sibling_ticks(), time.monotonic()
            result = pps, lost
            wait = max(w1 - w0, gen_wait) / 1e6
            busy = max([(b1[c] - b0[c]) / 100 / (t1 - t0) for c in b0], default=0)
            quiet = wait <= WAIT_MS and busy <= BUSY
            if os.environ.get('VERBOSE'):
                print(f'  rate={rate} pps={result[0]:.0f} lost={result[1]} wait_ms={wait:.2f} '
                      f'sibling_busy={busy:.3f} {"" if quiet else "DISCARDED"}', file=sys.stderr)
            if quiet:
                return result
            discarded += 1
            time.sleep(0.2)
        print('no result: the host is too busy')
        sys.exit(75)

    def send(rate, seconds):
        count = round(rate * seconds)
        before = tx()
        gen = subprocess.Popen(
            ['taskset', '-c', GCPU, f'{HERE}/target/release/generator', 'esp' if proto == 'esp' else 'mcast',
             'send', 'pool', '0', str(count), str(size - (20 if proto == 'esp' else 28))],
            env={**os.environ, 'BENCH_DEV': 'g0', 'BENCH_SRC': '10.88.0.1', 'BENCH_DST': f'239.1.2.3:{port}',
                 'BENCH_RATE': str(rate), 'BENCH_BATCH': '4' if DELAY else '64', 'BENCH_SEQ': '1' if DELAY else '0'}, stdout=subprocess.PIPE, text=True)
        # Its times can be read after it exits and before it is reaped.
        os.waitid(os.P_PID, gen.pid, os.WEXITED | os.WNOWAIT)
        gen_wait = waited(gen.pid)
        out = gen.communicate()[0]
        time.sleep(0.2)
        sent = count - int(re.search(r'errs=(\d+)', out).group(1))
        pps = float(re.search(r'pps=\s*(\d+)', out).group(1))
        return pps, sent * fan - (tx() - before), gen_wait

    def delay(rate):
        caps = {d: subprocess.Popen(
            ['taskset', '-c', os.environ.get('CAPTURE_CPUS', '9,11'), 'tcpdump', '-Z', 'root', '-i', d, '-nn', '-q',
             '-B', '16384', '--time-stamp-precision=nano', '-s', '96', '-w', f'{tmp}/{d}.pcap',
             'ip proto 50 and ip[32:4] % 61 = 0'], stderr=subprocess.PIPE, text=True) for d in ('g0', 'bench1')}
        time.sleep(0.7)
        result = send(rate, 2)
        time.sleep(1.2)  # tcpdump gets its last packets after up to 1 s
        for c in caps.values():
            c.terminate()
            err = c.communicate()[1]
            assert re.search(r'^0 packets dropped by kernel', err, re.M), err
        sent, copies = packets(f'{tmp}/g0.pcap'), packets(f'{tmp}/bench1.pcap')
        times.append(sorted((copies[n] - t) / 1000 for n, t in sent.items() if n in copies))
        return result

    times = []

    try:
        time.sleep(2)
        worker = next(p for p in children(relay.pid) if b'm0' in open(f'/proc/{p}/cmdline', 'rb').read())
        trial(10_000, 0.2)
        if trial(10_000, 0.2)[1] != 0:
            log.seek(0)
            sys.exit(f'the relay does not relay at 10k/s:\n{log.read()[-2000:]}')
        for rate in DELAY:
            pps, lost = trial(rate, 2, delay)
            d = times[-1]
            q = [d[int(p * len(d))] for p in (0.5, 0.9, 0.99)]
            print(f'proto={proto} size={size} fanout={fan} mode={mode} rate={rate} pps={pps:.0f} lost={lost} '
                  f'p50={q[0]:.2f} p90={q[1]:.2f} p99={q[2]:.2f} n={len(d)}', flush=True)
        if DELAY:
            sys.exit(0)
        lo, hi, top = 0, len(RATES), None
        while hi - lo > 1:
            mid = (lo + hi) // 2
            pps, lost = trial(RATES[mid], 1)
            if lost <= 0 and pps < RATES[mid] * 0.97:
                top = pps  # no loss at all that the generator can send
                hi = mid
            elif lost <= 0:
                lo = mid
            else:
                hi, top = mid, None
        while True:
            runs = []
            while len(runs) < 3 and all(lost <= 0 for _, lost in runs):
                runs.append(trial(RATES[lo], 2))
            if all(lost <= 0 for _, lost in runs) or lo == 0:
                break
            lo, top = lo - 1, None
        lossless = all(lost <= 0 for _, lost in runs)
        pps = sorted(p for p, _ in runs)[1] if lossless else 0
        bits = pps * fan * (size + 14) * 8
        print(f'proto={proto} size={size} fanout={fan} mode={mode} pps={pps:.0f} copies={pps * fan:.0f} '
              f'gbps={bits / 1e9:.2f} limit={"generator" if top else "relay"} discarded={discarded}')
    finally:
        relay.terminate()
        relay.wait()
