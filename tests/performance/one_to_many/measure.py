#!/usr/bin/env python3
"""Step 3 of tests/scenarios/one_to_many.md: one of 50 sites fails.

usage (root): measure.py <directory of mcrd and mcrctl> [runs for each mode]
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
RUNS = int(sys.argv[2]) if len(sys.argv) > 2 else 3
SITES, FAILS = 50, 10
VIDEO, VOICE = ('239.20.0.1', 0x88), ('239.20.0.2', 0xB8)
HEAD = struct.Struct('!II')  # stream, sequence number
# Time in s, and what happens then to the site that fails.
EVENTS = [(0, 'nothing'), (3, 'link down'), (5, 'link up'), (8, 'interface deleted'), (10, 'interface made again')]
END = 14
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


def play(egress):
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
            for n in range(1, SITES + 1):
                make_site(n)
            log = open(f'{tmp}/log', 'w+')
            spawn(f'{BIN}/mcrd', 'supervisor', '--control-socket-path', f'{tmp}/s', stdout=log, stderr=log)
            while not os.path.exists(f'{tmp}/s'):
                time.sleep(0.05)

            def ctl(*args):
                return run(f'{BIN}/mcrctl', '--socket-path', f'{tmp}/s', *args)

            for group, _ in VIDEO, VOICE:
                ctl('add', '--input-interface', 'in0', '--input-group', group, '--input-port', '5000', '--egress', egress,
                    '--outputs', ','.join(f'{group}:5000:site{n}' for n in range(1, SITES + 1)))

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
            log.seek(0)
            if os.environ.get('LOG'):
                open(os.environ['LOG'], 'w').write(log.read())
            return report(egress, read_pcap(f'{tmp}/gen', False), read_pcap(f'{tmp}/far', True), did, before != after)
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


print('| Mode | Event at one site | Packets sent | Other sites that lost packets | Most lost at one of them | Longest gap for them | Feed back at the site |')
print('| --- | --- | --- | --- | --- | --- | --- |')
for _ in range(RUNS):
    for mode in 'republish', 'forward':
        play(mode)
