#!/usr/bin/env python3
"""Play tests/scenarios/remote_site.md: a feed through WireGuard, with MCR at each end.

usage (root): measure.py <directory of mcrd and mcrctl> [part...]
The default is all parts, side by side. Each part makes two network
namespaces, joined by a slow line, and deletes them. Has no pass mark.
LOG=<directory> keeps the logs of mcrd.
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
VIDEO, SPEECH = ('239.20.0.1', 0x88, 6000), ('239.20.0.2', 0xB8, 6001)
NAMES = ['video', 'speech']
HEAD = struct.Struct('!II')  # stream, sequence number
LINE = ['rate', '20mbit', 'delay', '20ms', 'limit', '1000']
KEEP = 25  # PersistentKeepalive of the branch, in s
# part: (packet size of the video, length in s, [(time, event)], keepalive)
PARTS = {
    'normal': (1372, 10, [], KEEP),
    'large packets': (1400, 10, [], KEEP),
    'internet fails': (1372, 22, [(3, 'line down'), (13, 'line up')], KEEP),
    'main tunnel restarts': (1372, 20, [(3, 'delete A'), (5, 'make A')], KEEP),
    'branch tunnel restarts': (1372, 30, [(3, 'delete B'), (5, 'make B')], KEEP),
    'branch tunnel restarts, no keepalive': (1372, 30, [(3, 'delete B'), (5, 'make B')], 0),
    'main worker killed': (1372, 18, [(11, 'kill A')], KEEP),
    'branch worker killed': (1372, 18, [(11, 'kill B')], KEEP),
}


def schedule(size, end):
    """[(time, stream, frame, bytes)]"""
    usual, out = (4e6 / 8 * 2 - 75_000) / 59, []
    for f in range(end * 30):
        n = round((75_000 if f % 60 == 30 else usual) / size)
        out += [(f / 30 + k * 12e-6, 0, f, size) for k in range(n)]
    out += [(f / 50 + 0.0007, 1, f, 172) for f in range(end * 50)]
    return sorted(out)


def generate(plan, start):
    socks, seq, ready = [], [0, 0], []
    for group, tos, _ in VIDEO, SPEECH:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.setsockopt(socket.IPPROTO_IP, socket.IP_TOS, tos)
        s.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_TTL, 16)
        s.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_IF, socket.inet_aton('10.0.0.1'))
        s.connect((group, 5000))
        socks.append(s)
    for t, i, _, size in plan:
        ready.append((start + int(t * 1e9), socks[i], HEAD.pack(i, seq[i]).ljust(size, b'\0')))
        seq[i] += 1
    gc.disable()
    for at, s, data in ready:
        while (left := at - time.monotonic_ns()) > 0:
            time.sleep(left / 1e9)
        s.send(data)


def read_pcap(path):
    """{(stream, sequence number): (time in ns, TOS)}"""
    data, out, off = open(path, 'rb').read(), {}, 24
    while off + 16 <= len(data):
        sec, nsec, incl, _ = struct.unpack_from('<IIII', data, off)
        if off + 16 + incl > len(data):
            break
        ip = off + 16 + 14
        out[HEAD.unpack_from(data, ip + 28)] = (sec * 10**9 + nsec, data[ip + 1])
        off += 16 + incl
    return out


def play(part):
    size, end, events, keep = PARTS[part]
    ns = {x: f'mcrvpn{os.getpid()}{x}' for x in 'AB'}
    procs, logs = [], {}

    def run(x, *cmd, **kw):
        return subprocess.run(['ip', 'netns', 'exec', ns[x], *cmd], check=True, capture_output=True, text=True, **kw).stdout

    def spawn(x, *cmd, **kw):
        procs.append(subprocess.Popen(['ip', 'netns', 'exec', ns[x], *cmd], **kw))
        return procs[-1]

    with tempfile.TemporaryDirectory() as tmp:
        keys = {}
        for x in 'AB':
            private = subprocess.run(['wg', 'genkey'], check=True, capture_output=True, text=True).stdout
            with open(f'{tmp}/{x}.key', 'w', opener=lambda p, f: os.open(p, f, 0o600)) as f:
                f.write(private)
            keys[x] = subprocess.run(['wg', 'pubkey'], input=private, check=True, capture_output=True, text=True).stdout.strip()

        def tunnel(x):
            """What wg-quick up does"""
            peer, n = ('B', 1) if x == 'A' else ('A', 2)
            run(x, 'ip', 'link', 'add', 'wg0', 'type', 'wireguard')
            alive = ['persistent-keepalive', str(keep)] if x == 'B' and keep else []
            run(x, 'wg', 'set', 'wg0', 'private-key', f'{tmp}/{x}.key', 'listen-port', '51820', 'peer', keys[peer],
                'allowed-ips', '10.100.0.0/24', 'endpoint', f'192.0.2.{3 - n}:51820', *alive)
            run(x, 'ip', 'addr', 'add', f'10.100.0.{n}/24', 'dev', 'wg0')
            run(x, 'ip', 'link', 'set', 'wg0', 'mtu', '1420', 'up')

        def line(*extra):
            for x in 'AB':
                run(x, 'tc', 'qdisc', 'replace', 'dev', 'wan', 'root', 'netem', *LINE, *extra)

        def ctl(x, *args):
            return run(x, f'{BIN}/mcrctl', '--socket-path', f'{tmp}/{x}.sock', *args)

        try:
            for x in 'AB':
                subprocess.run(['ip', 'netns', 'add', ns[x]], check=True)
                run(x, 'sysctl', '-qw', 'net.ipv6.conf.default.disable_ipv6=1')
            run('A', 'ip', 'link', 'add', 'wan', 'type', 'veth', 'peer', 'name', 'wan', 'netns', ns['B'])
            for x, a, b in ('A', 'gen', 'in0'), ('A', 'local', 'localrx'), ('B', 'lan', 'lanrx'):
                run(x, 'ip', 'link', 'add', a, 'type', 'veth', 'peer', 'name', b)
                run(x, 'ip', 'link', 'set', a, 'up')
                run(x, 'ip', 'link', 'set', b, 'up')
            for x, dev, addr in ('A', 'gen', '10.0.0.1'), ('A', 'local', '10.0.1.1'), ('B', 'lan', '10.2.0.1'), ('A', 'wan', '192.0.2.1'), ('B', 'wan', '192.0.2.2'):
                run(x, 'ip', 'addr', 'add', f'{addr}/24', 'dev', dev)
                run(x, 'ip', 'link', 'set', dev, 'up')
            for x in 'AB':
                run(x, 'ip', 'link', 'set', 'lo', 'up')
                tunnel(x)
            line()
            for x in 'AB':
                logs[x] = open(f'{tmp}/{x}.log', 'w+')
                spawn(x, f'{BIN}/mcrd', 'supervisor', '--control-socket-path', f'{tmp}/{x}.sock', stdout=logs[x], stderr=logs[x],
                      env={**os.environ, 'MCR_STATS_INTERVAL_MS': '500'})
                while not os.path.exists(f'{tmp}/{x}.sock'):
                    time.sleep(0.05)
            for group, _, port in VIDEO, SPEECH:
                ctl('A', 'add', '--input-interface', 'in0', '--input-group', group, '--input-port', '5000',
                    '--outputs', f'10.100.0.2:{port}:wg0,{group}:5000:local')
                ctl('B', 'add', '--input-interface', 'wg0', '--input-group', '10.100.0.2', '--input-port', str(port),
                    '--outputs', f'{group}:5000:lan')
            run('B', 'ping', '-c', '2', '-W', '3', '10.100.0.1')  # the tunnel works before the start
            taps = []
            for x, dev in ('A', 'gen'), ('A', 'localrx'), ('B', 'lanrx'):
                tap = spawn(x, 'tcpdump', '-i', dev, '-s', '80', '-B', '16384', '--time-stamp-precision=nano', '-w', f'{tmp}/{dev}',
                            'udp dst port 5000', stderr=subprocess.PIPE, text=True)
                while 'listening' not in tap.stderr.readline():
                    pass
                taps.append(tap)
            plan = schedule(size, end)
            start = time.monotonic_ns() + int(5e8)
            pid = os.fork()
            if pid == 0:
                os.setns(os.open(f'/run/netns/{ns["A"]}', os.O_RDONLY))
                generate(plan, start)
                os._exit(0)
            did = []
            for t, what in events:
                time.sleep(max(0, start / 1e9 + t - time.monotonic()))
                verb, x = what.split()
                pids = [w['pid'] for w in json.loads(ctl(x, 'list-workers'))['Workers']] if verb == 'kill' else []
                did.append(time.time_ns())
                if verb == 'delete':
                    run(x, 'ip', 'link', 'del', 'wg0')
                elif verb == 'make':
                    tunnel(x)
                elif verb == 'kill':
                    for p in pids:
                        os.kill(p, signal.SIGKILL)
                else:
                    line(*(['loss', '100%'] if x == 'down' else []))
            _, status = os.waitpid(pid, 0)
            if status:
                raise RuntimeError('the generator failed')
            time.sleep(2)
            for tap in taps:
                subprocess.run(['pkill', '-INT', '-P', str(tap.pid)], check=False)
                tap.send_signal(signal.SIGINT)
                if int(re.search(r'(\d+) packets? dropped by kernel', tap.communicate(timeout=20)[1])[1]):
                    raise RuntimeError('tcpdump missed packets')
            report(part, plan, events, did, *(read_pcap(f'{tmp}/{d}') for d in ('gen', 'localrx', 'lanrx')))
            for x in 'AB':
                logs[x].seek(0)
                text = logs[x].read()
                if os.environ.get('LOG'):
                    open(f'{os.environ["LOG"]}/{part.replace(" ", "_")}_{x}.log', 'w').write(text)
                for tag in 'STATS]', 'STATS:DROP]':
                    dev = 'in0' if x == 'A' else 'wg0'
                    last = [ln for ln in text.splitlines() if tag in ln and f'if={dev} ' in ln][-1:]
                    for ln in last:
                        print(f'    MCR {x}: ' + ln[ln.index('['  + tag):].split('"')[0])
        finally:
            for p in reversed(procs):
                p.terminate()
            for p in procs:
                p.wait(timeout=20)
            for x in 'AB':
                subprocess.run(['ip', 'netns', 'del', ns[x]], check=False)


def report(part, plan, events, did, sent, local, lan):
    print(f'\n## {part}')
    frame, seq = {}, [0, 0]
    for _, i, f, _ in plan:
        frame[i, seq[i]] = f
        seq[i] += 1
    if len(sent) != len(plan):
        raise RuntimeError(f'{len(sent)} of {len(plan)} packets sent')
    for i, name in enumerate(NAMES):
        mine = {k: t for k, (t, _) in sent.items() if k[0] == i}
        lost = [k for k in mine if k not in lan]
        delay = sorted((lan[k][0] - t) / 1e6 for k, t in mine.items() if k in lan)
        text = f'{name}: lost at the branch {len(lost)} of {len(mine)}, at the local output {sum(k not in local for k in mine)}'
        if name == 'video':
            text += f'; incomplete frames {len({frame[k] for k in lost})} of {len({frame[k] for k in mine})}'
        if delay:
            text += f'; delay median {delay[len(delay) // 2]:.0f} ms, 99% {delay[int(len(delay) * .99)]:.0f} ms, worst {delay[-1]:.0f} ms'
            text += f'; TOS {sorted({hex(lan[k][1]) for k in mine if k in lan})}'
        print('  ' + text)
        if did:
            before = [k for k in lost if mine[k] < did[0]]
            back = [t for k, (t, _) in lan.items() if k[0] == i and t > did[-1] and mine[k] > did[-1]]
            after = [k for k in lost if back and mine[k] > min(back)]
            print(f'    lost before "{events[0][1]}": {len(before)}; first packet {(min(back) - did[-1]) / 1e6:.0f} ms after "{events[-1][1]}"; '
                  f'lost after that: {len(after)}' if back else f'    lost before: {len(before)}; NO packet after "{events[-1][1]}"')
        else:
            print('    lost at (s):', [round((mine[k] - min(mine.values())) / 1e9, 2) for k in lost[:12]])
    sys.stdout.flush()


parts = sys.argv[2:] or list(PARTS)
if len(parts) == 1:
    play(parts[0])
else:
    runs = [subprocess.Popen([sys.executable, __file__, BIN, p], stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True) for p in parts]
    for r in runs:
        print(r.communicate()[0], end='')
