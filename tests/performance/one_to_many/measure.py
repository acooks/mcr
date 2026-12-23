#!/usr/bin/env python3
"""Play tests/scenarios/one_to_many.md: one feed to 50 sites.

usage (root): measure.py <directory of mcrd and mcrctl> fault [runs] [mode...]
              measure.py <directory of mcrd and mcrctl> steps [runs] [mode...]
              measure.py <directory of mcrd and mcrctl> queues [runs] [mode...]
fault: step 3, one site fails. steps: the other steps, with three kinds of port.
queues: normal traffic only, with more kinds of queue at a 1 Gbit/s port.
The modes are republish and forward; the default is both.
Uses a network namespace of its own. Has no pass mark.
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

BIN = os.path.abspath(sys.argv[1])
PART = sys.argv[2]
RUNS = int(sys.argv[3]) if len(sys.argv) > 3 else 1
MODES = sys.argv[4:] or ['republish', 'forward']
SITES, FAILS = 50, 10
VIDEO, VOICE = ('239.20.0.1', 0x88), ('239.20.0.2', 0xB8)
HEAD = struct.Struct('!II')  # stream, sequence number
# Time in s, and what happens then to the site that fails.
EVENTS, END = {
    'fault': ([(0, 'nothing'), (3, 'link down'), (5, 'link up'), (8, 'interface deleted'), (10, 'interface made again')], 14),
    'steps': ([(0, 'normal'), (6, 'site added'), (8, 'site removed'), (10, 'worker killed')], 14),
    'queues': ([(0, 'normal')], 10),
}[PART]
# The queue of the port to the sites. The link of a veth has no speed limit.
SHAPE = ['htb', 'rate', '1gbit', 'overhead', '24', 'burst', '32k', 'cburst', '32k', 'quantum', '1514']
PORTS = {
    'no limit': None,
    '1 Gbit/s, fq_codel': ['fq_codel'],
    '1 Gbit/s, pfifo 1000': ['pfifo', 'limit', '1000'],
}
QUEUES = {
    'no limit': None,
    'pfifo, 1000': ['pfifo', 'limit', '1000'],
    'pfifo, 10000': ['pfifo', 'limit', '10000'],
    'pfifo_fast, 1000': ['pfifo_fast'],
    'pfifo_fast, 10000': ['pfifo_fast'],
    'fq_codel, 1000': ['fq_codel', 'limit', '1000'],
    'fq_codel, 10240 (default)': ['fq_codel'],
    'fq (default)': ['fq'],
    'cake (default)': ['cake'],
}
if PART == 'queues':
    PORTS = QUEUES
NS = f'mcrsites{os.getpid()}'


def schedule():
    """[(time, stream, bytes)]: 30 frames/s with a key frame every 2 s, and speech"""
    usual, out = (8e6 / 8 * 2 - 150_000) / 59, []
    for f in range(END * 30):
        size = 150_000 if f % 60 == 30 else usual
        n = round(size / 1400)
        out += [(f / 30 + k * 12e-6, 0, 1400) for k in range(n)]
    out += [(f / 50 + 0.0007, 1, 172) for f in range(END * 50)]
    return sorted(out)


def generate(start):
    """Runs in the namespace, in a process of its own."""
    socks, seq, ready = [], [0, 0], []
    for group, tos in VIDEO, VOICE:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.setsockopt(socket.IPPROTO_IP, socket.IP_TOS, tos)
        s.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_TTL, 16)
        s.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_IF, socket.inet_aton('10.0.0.1'))
        s.connect((group, 5000))
        socks.append(s)
    for t, i, size in schedule():
        ready.append((start + int(t * 1e9), socks[i], HEAD.pack(i, seq[i]).ljust(size, b'\0')))
        seq[i] += 1
    gc.disable()
    for at, s, data in ready:
        while (left := at - time.monotonic_ns()) > 0:
            if left > 300_000:
                time.sleep((left - 200_000) / 1e9)
        s.send(data)


def read_pcap(path, tagged):
    """[(time in ns, site, stream, sequence number)]"""
    data, out, off = open(path, 'rb').read(), [], 24
    assert struct.unpack_from('<I', data)[0] == 0xA1B23C4D, 'not a nanosecond pcap'
    while off + 16 <= len(data):
        sec, nsec, incl, _ = struct.unpack_from('<IIII', data, off)
        if off + 16 + incl > len(data):
            break
        frame, site = off + 16, 0
        if tagged:
            assert data[frame + 12:frame + 14] == b'\x81\x00', 'no VLAN tag'
            site = (struct.unpack_from('!H', data, frame + 14)[0] & 0xFFF) - 100
            frame += 4
        out.append((sec * 10**9 + nsec, site, *HEAD.unpack_from(data, frame + 42)))
        off += 16 + incl
    return out


def play(egress, port):
    subprocess.run(['ip', 'netns', 'add', NS], check=True)
    procs = []

    def run(*cmd):
        return subprocess.run(['ip', 'netns', 'exec', NS, *cmd], check=True, capture_output=True, text=True).stdout

    def spawn(*cmd, **kw):
        procs.append(subprocess.Popen(['ip', 'netns', 'exec', NS, *cmd], **kw))
        return procs[-1]

    def make_site(n):
        dev = f'site{n}'
        run('ip', 'link', 'add', 'link', 'trunk', 'name', dev, 'type', 'vlan', 'id', str(100 + n))
        run('ip', 'addr', 'add', f'10.1.{n}.1/24', 'dev', dev)
        run('ip', 'link', 'set', dev, 'up')

    with tempfile.TemporaryDirectory() as tmp:
        try:
            run('sysctl', '-qw', 'net.ipv6.conf.default.disable_ipv6=1')
            for a, b in ('gen', 'in0'), ('trunk', 'far'):
                run('ip', 'link', 'add', a, 'type', 'veth', 'peer', 'name', b)
            for dev in 'lo', 'gen', 'in0', 'trunk', 'far':
                run('ip', 'link', 'set', dev, 'up')
            run('ip', 'addr', 'add', '10.0.0.1/24', 'dev', 'gen')
            if PORTS[port]:
                # pfifo_fast takes its limit from the device.
                run('ip', 'link', 'set', 'trunk', 'txqueuelen', '10000' if '10000' in port else '1000')
                run('tc', 'qdisc', 'add', 'dev', 'trunk', 'root', 'handle', '1:', 'htb', 'default', '1')
                run('tc', 'class', 'add', 'dev', 'trunk', 'parent', '1:', 'classid', '1:1', *SHAPE)
                run('tc', 'qdisc', 'add', 'dev', 'trunk', 'parent', '1:1', *PORTS[port])
            for n in range(1, SITES + 2):  # the last one gets the feed in 'site added' only
                make_site(n)
            log = open(f'{tmp}/log', 'w+')
            first = ['chrt', '--fifo', '10'] if PART == 'queues' else []
            spawn(*first, f'{BIN}/mcrd', 'supervisor', '--control-socket-path', f'{tmp}/s', stdout=log, stderr=log)
            while not os.path.exists(f'{tmp}/s'):
                time.sleep(0.05)

            def ctl(*args):
                return run(f'{BIN}/mcrctl', '--socket-path', f'{tmp}/s', *args)

            def feed(sites):
                for group, _ in VIDEO, VOICE:
                    ctl('add', '--rule-id', group, '--input-interface', 'in0', '--input-group', group, '--input-port', '5000',
                        '--egress', egress, '--outputs', ','.join(f'{group}:5000:site{n}' for n in range(1, sites + 1)))

            feed(SITES)

            def workers():
                return [w['pid'] for w in json.loads(ctl('list-workers'))['Workers']]

            before, taps = workers(), {}
            for dev, what in ('gen', 'udp port 5000'), ('far', 'vlan and udp port 5000'):
                taps[dev] = spawn('tcpdump', '-i', dev, '-s', '80', '-B', '65536', '--time-stamp-precision=nano',
                                  '-w', f'{tmp}/{dev}', what, stderr=subprocess.PIPE, text=True)
            for tap in taps.values():
                while 'listening' not in tap.stderr.readline():
                    pass
            start = time.monotonic_ns() + int(1e9)
            wall = time.time_ns() - time.monotonic_ns()
            pid = os.fork()
            if pid == 0:
                if PART == 'queues':
                    # Other work on the computer must not delay the traffic.
                    os.sched_setscheduler(0, os.SCHED_FIFO, os.sched_param(10))
                os.setns(os.open(f'/run/netns/{NS}', os.O_RDONLY))
                generate(start)
                os._exit(0)
            did, dev = [], f'site{FAILS}'
            for t, what in EVENTS:
                time.sleep(max(0, start / 1e9 + t - time.monotonic()))
                did.append(time.time_ns() if t else start + wall)
                if what == 'link down':
                    run('ip', 'link', 'set', dev, 'down')
                elif what == 'link up':
                    run('ip', 'link', 'set', dev, 'up')
                elif what == 'interface deleted':
                    run('ip', 'link', 'del', dev)
                elif what == 'interface made again':
                    make_site(FAILS)
                elif what == 'site added':
                    feed(SITES + 1)
                elif what == 'site removed':
                    feed(SITES)
                elif what == 'worker killed':
                    pid1, = workers()
                    os.kill(pid1, signal.SIGKILL)
            _, status = os.waitpid(pid, 0)
            if status:
                raise RuntimeError('the generator failed')
            time.sleep(1.5)
            after = workers()
            for dev, tap in taps.items():
                subprocess.run(['pkill', '-INT', '-P', str(tap.pid)], check=False)
                tap.send_signal(signal.SIGINT)
                missed = int(re.search(r'(\d+) packets? dropped by kernel', tap.communicate(timeout=20)[1])[1])
                if missed:
                    raise RuntimeError(f'tcpdump on {dev} missed {missed} packets')
            if PART == 'queues':
                return report_queue(egress, port, read_pcap(f'{tmp}/gen', False), read_pcap(f'{tmp}/far', True), start + wall,
                                    run('tc', '-s', 'qdisc', 'show', 'dev', 'trunk'))
            log.seek(0)
            if os.environ.get('LOG'):
                open(os.environ['LOG'], 'w').write(log.read())
            return (report if PART == 'fault' else report_steps)(f'{egress} | {port}', read_pcap(f'{tmp}/gen', False), read_pcap(f'{tmp}/far', True), did, before != after)
        finally:
            for p in reversed(procs):
                p.terminate()
            for p in procs:
                p.wait(timeout=20)
            subprocess.run(['ip', 'netns', 'del', NS], check=False)


def report(egress, sent, got, did, restarted):
    at = {(s, q): t for t, _, s, q in sent}
    arrived = {}
    for t, site, s, q in got:
        arrived.setdefault((s, q), {}).setdefault(site, []).append(t)
    double = sum(len(ts) - 1 for sites in arrived.values() for ts in sites.values())
    others = [n for n in range(1, SITES + 1) if n != FAILS]
    for i, (_, what) in enumerate(EVENTS):
        end = did[i + 1] if i + 1 < len(did) else 2**63
        mine = sorted((t, k) for k, t in at.items() if did[i] <= t < end)
        lost = {n: 0 for n in others}
        times, back = [], None
        for t, k in mine:
            sites = arrived.get(k, {})
            for n in others:
                lost[n] += n not in sites
            if all(n in sites for n in others):
                times.append(t)
            if back is None and FAILS in sites:
                back = (t - did[i]) / 1e6
        gap = max([b - a for a, b in zip([mine[0][0], *times], [*times, mine[-1][0]])]) / 1e6
        hit = sum(1 for x in lost.values() if x)
        if what in ('link up', 'interface made again'):
            site = f'{back:.0f} ms' if back is not None else 'not again'
        else:
            site = '-'
        print(f'| {egress} | {what} | {len(mine)} | {hit} of {len(others)} | {max(lost.values())} | {gap:.0f} ms | {site} |', flush=True)
    print(f'  {egress}: the worker was {"" if restarted else "not "}replaced; {double} double copies', file=sys.stderr, flush=True)


def report_steps(name, sent, got, did, _):
    """What the people at the worst site get, in each step"""
    at = {(s, q): t for t, _, s, q in sent}
    arrived = {(site, s, q): t for t, site, s, q in got}
    frame, starts = {}, {}  # video sequence number -> frame, frame -> time sent
    seq = 0
    usual = round((8e6 / 8 * 2 - 150_000) / 59 / 1400)
    for f in range(END * 30):
        n = round(150_000 / 1400) if f % 60 == 30 else usual
        for q in range(seq, seq + n):
            frame[q] = f
        starts[f] = at[0, seq]
        seq += n
    # A frame belongs to the step in which its last packet was sent.
    sent_by = {frame[q]: t for (s, q), t in sorted(at.items(), key=lambda p: p[1]) if s == 0}
    key_times = [t for f, t in starts.items() if f % 60 == 30]
    for i, (_, what) in enumerate(EVENTS):
        end = did[i + 1] if i + 1 < len(did) else 2**63
        parts = [(what, lambda t: True)]
        if i == 0:
            near = lambda t: any(0 <= t - k < 70e6 for k in key_times)
            parts = [('1 normal', lambda t: not near(t)), ('2 key frame', near)]
        for title, wanted in parts:
            video = [q for (s, q), t in at.items() if s == 0 and did[i] <= sent_by[frame[q]] < end and wanted(starts[frame[q]])]
            voice = [q for (s, q), t in at.items() if s == 1 and did[i] <= t < end and wanted(t)]
            bad = lost = 0
            whole, wait, gap, slow = [], [], 0, 0
            for n in range(1, SITES + 1):
                missing = {frame[q] for q in video if (n, 0, q) not in arrived}
                bad = max(bad, len(missing))
                last = {}
                for q in video:
                    if frame[q] not in missing:
                        last[frame[q]] = max(last.get(frame[q], 0), arrived[n, 0, q])
                whole += [(t - starts[f]) / 1e6 for f, t in last.items()]
                lost = max(lost, sum((n, 1, q) not in arrived for q in voice))
                times = sorted((arrived[n, 1, q], at[1, q]) for q in voice if (n, 1, q) in arrived)
                wait += [(a - b) / 1e6 for a, b in times]
                slow += any(a - b > 20e6 for a, b in times)
                if i:  # a gap can start with the event
                    times.insert(0, (did[i], did[i]))
                if title != '2 key frame':
                    gap = max([gap] + [(b[0] - a[0]) / 1e6 for a, b in zip(times, times[1:]) if title != '1 normal' or b[1] - a[1] < 30e6])
            worst = lambda xs: f'{max(xs):.1f} ms' if xs else '-'
            print(f'| {name} | {title} | {bad} of {len({frame[q] for q in video})} | {worst(whole)} | {lost} of {len(voice)} | '
                  f'{worst(wait)} | {slow} | {f"{gap:.0f} ms" if gap else "-"} |', flush=True)
    new = [t for (n, _, _), t in arrived.items() if n == SITES + 1]
    last = [t for t in new if t > did[2]]
    print(f'  the added site got its first packet after {(min(new) - did[1]) / 1e6:.0f} ms, '
          f'and {len(last)} packets after its removal began', file=sys.stderr, flush=True)


def report_queue(egress, port, sent, got, start, stats):
    """Returns whether the generator was on time. If not, the run says nothing."""
    plan = sorted(t for t, i, _ in schedule() if i == 1)
    at = {(s, q): t for t, _, s, q in sent}
    if max(at[1, q] - start - t * 1e9 for q, t in enumerate(plan)) > 5e6:
        return False
    arrived = {(site, s, q): t for t, site, s, q in got}
    frame, starts = {}, {}
    for t, _, s, q in sorted(sent):
        if s == 0:
            f = round((t - start) / 1e9 * 30 - 0.05)
            frame[q] = f
            starts.setdefault(f, t)
    late, lost, whole, bad = [], 0, {True: [], False: []}, {True: 0, False: 0}
    for n in range(1, SITES + 1):
        for (s, q), t in at.items():
            if s == 1:
                if (n, 1, q) in arrived:
                    late.append((arrived[n, 1, q] - t) / 1e6)
                else:
                    lost += 1
        end = dict.fromkeys(starts, 0)
        for q, f in frame.items():
            end[f] = max(end[f], arrived.get((n, 0, q), 1 << 63))
        for f, t in end.items():
            key = f % 60 == 30
            if t == 1 << 63:
                bad[key] += 1
            else:
                whole[key].append((t - starts[f]) / 1e6)
    late.sort()
    share = lambda x, n: f'{100 * x / n:.1f}%' if x else '0'
    mid = lambda xs: f'{sorted(xs)[len(xs) // 2]:.0f} ms' if xs else '-'
    drops = [int(x) for x in re.findall(r'dropped (\d+)', stats)]
    print(f'| {egress} | {port} | {share(bad[False], bad[False] + len(whole[False]))} | {share(bad[True], bad[True] + len(whole[True]))} | '
          f'{share(lost, lost + len(late))} | {late[len(late) // 2]:.1f} ms | {late[int(len(late) * .99)]:.1f} ms | {late[-1]:.1f} ms | '
          f'{mid(whole[True])} | {len(at) * SITES - len(got)} | {max(drops, default=0)} |', flush=True)
    return True


if PART == 'queues':
    print('| Mode | Queue | Normal frames incomplete | Key frames incomplete | Speech lost | Speech delay, median | 99% | Worst | '
          'Key frame complete after, median | Copies lost | Drops counted by the queue |')
    print('| --- ' * 11 + '|')
    for _ in range(RUNS):
        for mode in MODES:
            for kind in PORTS:
                for attempt in range(5):
                    if play(mode, kind):
                        break
                    print(f'  {mode}, {kind}: the generator was late, again', file=sys.stderr, flush=True)
    sys.exit()

if PART == 'steps':
    print('| Mode | Port | Step | Incomplete frames at the worst site | Frame complete after, worst | Lost speech packets at the worst site | '
          'Speech delay, worst | Sites with speech over 20 ms late | Longest gap in speech |')
    print('| --- | --- | --- | --- | --- | --- | --- | --- | --- |')
    for _ in range(RUNS):
        for mode in MODES:
            for kind in PORTS:
                play(mode, kind)
    sys.exit()

print('| Mode | Port | Event at one site | Packets sent | Other sites that lost packets | Most lost at one of them | Longest gap for them | Feed back at the site |')
print('| --- | --- | --- | --- | --- | --- | --- | --- |')
for _ in range(RUNS):
    for mode in MODES:
        play(mode, 'no limit')
