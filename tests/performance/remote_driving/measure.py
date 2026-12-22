#!/usr/bin/env python3
"""Play the scenario of README.md and report what the driver would get.

usage (root): measure.py <directory of mcrd and mcrctl> [seconds for each step]
Uses a network namespace of its own. RELAY_CPU and GEN_CPU: default 5 and 7.
"""
import gc
import json
import os
import re
import signal
import socket
import struct
import subprocess
import sys
import tempfile
import time
from collections import defaultdict

BIN = os.path.abspath(sys.argv[1])
STEP = float(sys.argv[2]) if len(sys.argv) > 2 else 8.0
STEPS = ['1 normal', '2 key frames', '3 upload', '4 observer', '5 crash']
RELAY, GEN = int(os.environ.get('RELAY_CPU', 5)), int(os.environ.get('GEN_CPU', 7))
VEHICLES, OUTPUTS = 4, ['driver', 'observer', 'recorder']
EF, AF41 = 0xB8, 0x88
MTU_PAYLOAD, WIRE = 1400, 66      # bytes of overhead on the wire for each packet
LINK = 1e9
HEAD = struct.Struct('!HIHHI')    # stream, frame, index, packets in the frame, step
NS = f'mcrdrive{os.getpid()}'

# name: (marking, rate in bit/s, key frame in bytes), or (marking, packets/s, bytes)
CAMERAS = {'front': (AF41, 8e6, 150_000), 'left': (AF41, 3e6, 56_000), 'right': (AF41, 3e6, 56_000)}
SMALL = {'voice': (EF, 50, 172), 'status': (EF, 50, 100)}
STREAMS = [(v, name) for v in range(1, VEHICLES + 1) for name in (*CAMERAS, *SMALL)] + [(0, 'upload')]


def group(i):
    return f'239.20.0.{i + 1}'


def schedule():
    """[(time, stream, frame, index, count, bytes)], as they leave a gigabit link"""
    out, end = [], STEP * len(STEPS)
    for i, (v, name) in enumerate(STREAMS):
        if name in CAMERAS:
            _, rate, key = CAMERAS[name]
            usual = (rate / 8 * 2 - key) / 59
            # Spread the key frames in step 1. Align them after that.
            spread = (i * 7) % 60
            for f in range(int(end * 30)):
                t = f / 30
                is_key = (f + (spread if t < STEP else 0)) % 60 == 0
                n = max(1, round((key if is_key else usual) / MTU_PAYLOAD))
                out += [(t, i, f, k, n, MTU_PAYLOAD) for k in range(n)]
        elif name in SMALL:
            _, pps, size = SMALL[name]
            out += [(f / pps + i * 0.0007, i, f, 0, 1, size) for f in range(int(end * pps))]
        else:
            pps = 100e6 / 8 / MTU_PAYLOAD
            out += [(STEP * 2 + f / pps, i, f, 0, 1, MTU_PAYLOAD) for f in range(int((end - STEP * 2) * pps))]
    out.sort(key=lambda p: p[0])
    free, sent = 0.0, []
    for t, *rest in out:
        free = max(free, t) + (rest[-1] + WIRE) * 8 / LINK
        sent.append((free, *rest))
    return sent


def generate(packets, start):
    """Send each packet at its time. Runs in the namespace, on a CPU of its own."""
    os.sched_setaffinity(0, {GEN})
    socks = []
    for i, (_, name) in enumerate(STREAMS):
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        tos = AF41 if name in CAMERAS else EF if name in SMALL else 0
        s.setsockopt(socket.IPPROTO_IP, socket.IP_TOS, tos)
        s.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_IF, socket.inet_aton('10.0.0.1'))
        s.connect((group(i), 5000))
        socks.append(s)
    ready = [(int(t * 1e9) + start, socks[i], HEAD.pack(i, f, k, n, int(t // STEP)).ljust(size, b'\0'))
             for t, i, f, k, n, size in packets]
    gc.disable()
    now = time.monotonic_ns
    for at, s, data in ready:
        while now() < at:
            pass
        s.send(data)


def read_pcap(path):
    """{(stream, frame, index): (time in ns, packets in the frame, step)}"""
    data, out, off = open(path, 'rb').read(), {}, 24
    assert struct.unpack_from('<I', data)[0] == 0xA1B23C4D, 'not a nanosecond pcap'
    while off + 16 <= len(data):
        sec, nsec, incl, _ = struct.unpack_from('<IIII', data, off)
        if off + 16 + incl > len(data):
            break
        i, f, k, n, step = HEAD.unpack_from(data, off + 16 + 42)
        out[i, f, k] = (sec * 10**9 + nsec, n, step)
        off += 16 + incl
    return out


def quantile(xs, q):
    xs = sorted(xs)
    return xs[min(len(xs) - 1, int(q * len(xs)))] if xs else float('nan')


def report(sent, got, output):
    rows = {}
    for step, title in enumerate(STEPS):
        for kind in 'camera', 'voice', 'upload':
            for who in 'vehicle 1', 'others':
                frames, delays, lost, bad, total, gap = defaultdict(list), [], 0, 0, 0, 0.0
                arrivals = defaultdict(list)
                for key, (t, n, s) in sent.items():
                    v, name = STREAMS[key[0]]
                    mine = 'camera' if name in CAMERAS else 'voice' if name in SMALL else 'upload'
                    if s != step or mine != kind or (who == 'vehicle 1') != (v == 1):
                        continue
                    frames[key[:2]].append((t, got.get(key)))
                for (i, _), packets in frames.items():
                    total += 1
                    missing = sum(1 for _, g in packets if g is None)
                    lost += missing
                    if missing:
                        bad += 1
                    else:
                        delays.append((max(g[0] for _, g in packets) - max(t for t, _ in packets)) / 1e6)
                    arrivals[i] += [g[0] for _, g in packets if g]
                for times in arrivals.values():
                    times.sort()
                    gap = max([gap] + [(b - a) / 1e6 for a, b in zip(times, times[1:])])
                if total:
                    rows[title, kind, who] = (total, lost, bad, quantile(delays, .5), quantile(delays, .99), max(delays, default=float('nan')), gap)
    print(f'\n### At the {output}\n')
    print('| Step | Stream | Vehicle | Frames | Lost packets | Incomplete frames | Added delay, median | 99% | Worst | Longest gap |')
    print('| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |')
    for (title, kind, who), (total, lost, bad, a, b, c, gap) in rows.items():
        if kind == 'upload' and output != 'recorder':
            continue
        print(f'| {title} | {kind} | {who if kind != "upload" else "-"} | {total} | {lost} | {bad} | {a:.3f} ms | {b:.3f} ms | {c:.3f} ms | {gap:.0f} ms |')


def main():
    subprocess.run(['ip', 'netns', 'add', NS], check=True)
    with tempfile.TemporaryDirectory() as tmp:
        procs = []

        def run(*cmd, **kw):
            return subprocess.run(['ip', 'netns', 'exec', NS, *cmd], check=True, **kw)

        def spawn(*cmd, **kw):
            procs.append(subprocess.Popen(['ip', 'netns', 'exec', NS, *cmd], **kw))
            return procs[-1]

        def ctl(*args):
            t = time.monotonic()
            out = run(f'{BIN}/mcrctl', '--socket-path', f'{tmp}/s', *args, capture_output=True, text=True).stdout
            return out, (time.monotonic() - t) * 1000

        def add(i, extra=()):
            outs = [*OUTPUTS] if STREAMS[i][1] != 'upload' else ['recorder']
            ctl('add', '--rule-id', f'r{i}', '--input-interface', 'in0', '--input-group', group(i), '--input-port', '5000',
                '--outputs', ','.join(f'{group(i)}:5000:{o}' for o in (*outs, *extra)))

        try:
            run('ip', 'link', 'set', 'lo', 'up')
            links = [('in0', 'gen0', None)] + [(o, f'{o[:8]}_rx', f'10.1.{n}.1/24') for n, o in enumerate([*OUTPUTS, 'second'])]
            for a, b, addr in links:
                run('sysctl', '-qw', 'net.ipv6.conf.default.disable_ipv6=1')
                run('ip', 'link', 'add', a, 'type', 'veth', 'peer', 'name', b)
                if addr:
                    run('ip', 'addr', 'add', addr, 'dev', a)
                run('ip', 'link', 'set', a, 'up')
                run('ip', 'link', 'set', b, 'up')
            run('ip', 'addr', 'add', '10.0.0.1/24', 'dev', 'gen0')
            log = open(f'{tmp}/log', 'w+')
            spawn('taskset', '-c', str(RELAY), f'{BIN}/mcrd', 'supervisor', '--control-socket-path', f'{tmp}/s', stdout=log, stderr=log)
            while not os.path.exists(f'{tmp}/s'):
                time.sleep(0.05)
            for i in range(len(STREAMS)):
                add(i)
            taps = {}
            for dev in 'gen0', *(f'{o[:8]}_rx' for o in OUTPUTS):
                taps[dev] = spawn('tcpdump', '-i', dev, '-s', '80', '-B', '65536', '--time-stamp-precision=nano', '-w', f'{tmp}/{dev}',
                                  'udp', 'port', '5000', stderr=subprocess.PIPE, text=True)
            for tap in taps.values():
                while 'listening' not in tap.stderr.readline():
                    pass

            packets = schedule()
            start = time.monotonic_ns() + int(4e9)
            pid = os.fork()
            if pid == 0:
                ns = os.open(f'/run/netns/{NS}', os.O_RDONLY)
                os.setns(ns)
                generate(packets, start)
                os._exit(0)

            def until(t):
                time.sleep(max(0, start / 1e9 + t - time.monotonic()))

            print(f'load average {os.getloadavg()[0]:.1f} on {os.cpu_count()} CPUs; {len(packets) / STEP / len(STEPS):.0f} packets/s on average')
            until(STEP * 3 + STEP / 4)
            for i in range(5):
                add(i, extra=['second'])
            until(STEP * 3 + STEP * 3 / 4)
            for i in range(5):
                add(i)
            until(STEP * 4 + STEP / 4)
            workers = json.loads(ctl('list-workers')[0])['Workers']
            if len(workers) != 1:
                raise RuntimeError(f'{len(workers)} workers, not 1')
            os.kill(workers[0]['pid'], signal.SIGKILL)
            _, status = os.waitpid(pid, 0)
            if status:
                raise RuntimeError('the generator failed')
            time.sleep(2.5)  # tcpdump reads its buffer once a second
            for dev, tap in taps.items():
                subprocess.run(['pkill', '-INT', '-P', str(tap.pid)], check=False)
                tap.send_signal(signal.SIGINT)
                text = tap.communicate(timeout=10)[1]
                missed = int(re.search(r'(\d+) packets? dropped by kernel', text)[1])
                if missed:
                    raise RuntimeError(f'tcpdump on {dev} missed {missed} packets')
            sent = read_pcap(f'{tmp}/gen0')
            if len(sent) != len(packets):
                raise RuntimeError(f'{len(sent)} of {len(packets)} packets seen at the input')
            late = sorted(t[0] for t in sent.values())
            print(f'the generator took {(late[-1] - late[0]) / 1e9:.2f} s for {packets[-1][0] - packets[0][0]:.2f} s of traffic')
            for o in OUTPUTS:
                if o != 'observer':
                    report(sent, read_pcap(f'{tmp}/{o[:8]}_rx'), o)
        finally:
            for p in reversed(procs):
                p.terminate()
            for p in procs:
                p.wait(timeout=15)
            subprocess.run(['ip', 'netns', 'del', NS], check=False)


main()
