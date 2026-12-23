#!/usr/bin/env python3
"""Play tests/scenarios/unreachable_source.md: sensors with no route to or from the office.

usage (root): measure.py <directory of mcrd and mcrctl> [part...]
The default is all parts, side by side, about 70 s. Each part makes three
network namespaces (M: machines, R: MCR, O: office) and deletes them. Has no
pass mark. LOG=<directory> keeps the logs of mcrd.
"""
import gc
import json
import os
import random
import re
import signal
import socket
import struct
import subprocess
import sys
import tempfile
import time

BIN = os.path.abspath(sys.argv[1])
STREAMS = ['readings', 'vibration', 'alarm']
SIZE = [200, 1000, 100]
SENSORS = [40, 1, 1]
HEAD = struct.Struct('!QBBI')  # time sent (monotonic ns), stream, sensor, sequence number
FILLER = random.Random(1).randbytes(70_000)
RCVBUFFORCE, ADD_MEMBERSHIP = 33, socket.IP_ADD_MEMBERSHIP
ALARMS = [5, 15, 35, 65]
# part: (length in s, streams, rules from a file, [(time, event)])
PARTS = {
    'normal': (20, 'rva', False, []),
    'normal, rules in a file': (60, 'rva', True, []),
    'burst': (20, 'b', False, []),
    'alarm after silence': (66, 'a', False, []),
    'rule changes': (20, 'rv', False, [(2 + i / 4, 'change') for i in range(60)]),
    'link fails': (20, 'rv', False, [(5, 'link down'), (10, 'link up')]),
    'interface made again': (20, 'rv', False, [(5, 'delete'), (10, 'make')]),
    'interface away for 20 s': (40, 'rv', False, [(2, 'delete'), (22, 'make')]),
    'worker killed': (20, 'rv', False, [(10, 'kill')]),
    '1000 rule changes': (60, 'rv', False, [(5, 'many')]),
}


def group(side, stream):
    return f'239.30.{side}.{stream + 1}'


def body(stream, sensor, seq):
    """What a sensor says; the receiver works it out again and compares."""
    at = (stream * 7919 + sensor * 104729 + seq * 31) % 65521
    return FILLER[at:at + SIZE[stream] - HEAD.size]


def schedule(what, end):
    """[(time, stream, sensor)]"""
    out = []
    if 'r' in what:
        out += [(t + n / 40, 0, n) for t in range(end) for n in range(40)]
    if 'v' in what:
        out += [(i / 2000, 1, 0) for i in range(end * 2000)]
    if 'b' in what:
        out += [(t, 0, n) for t in range(1, end) for _ in range(25) for n in range(40)]
    if 'a' in what:
        out += [(t + 0.0123, 2, 0) for t in ALARMS if t < end]
    return sorted(out, key=lambda p: p[0])


def generate(plan, start):
    socks, seq = {}, {}
    for _, i, n in plan:
        if (i, n) not in socks:
            s = socks[i, n] = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            source = f'10.30.{i}.{n + 1}'
            s.bind((source, 0))
            s.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_IF, socket.inet_aton(source))
            s.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_TTL, 16)
            s.connect((group(0, i), 5000 + i))
            seq[i, n] = 0
    gc.disable()
    for t, i, n in plan:
        while (left := start + int(t * 1e9) - time.monotonic_ns()) > 0:
            time.sleep(left / 1e9)
        q = seq[i, n]
        seq[i, n] = q + 1
        socks[i, n].send(HEAD.pack(time.monotonic_ns(), i, n, q) + body(i, n, q))


def listener(side, address):
    """A socket for all streams, as an ordinary program makes it."""
    socks = []
    for i in range(3):
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.setsockopt(socket.SOL_SOCKET, RCVBUFFORCE, 1 << 26)
        s.bind((group(side, i), 5000 + i))
        s.setsockopt(socket.IPPROTO_IP, ADD_MEMBERSHIP, address(group(side, i)))
        s.setblocking(False)
        socks.append(s)
    return socks


def receive(socks, until, path):
    """Write (time received, packet) for each packet."""
    import select
    gc.disable()
    got, poll = [], select.poll()
    by = {s.fileno(): s for s in socks}
    for fd in by:
        poll.register(fd, select.POLLIN)
    while (left := until - time.monotonic_ns()) > 0:
        for fd, _ in poll.poll(min(left / 1e6, 200)):
            try:
                while True:
                    data = by[fd].recv(2048)
                    got.append((time.monotonic_ns(), data))
            except BlockingIOError:
                pass
    drops = sum(int(ln.split()[-1]) for ln in open('/proc/thread-self/net/udp').readlines()[1:])
    with open(path, 'wb') as f:
        f.write(struct.pack('!I', drops))
        for t, d in got:
            f.write(struct.pack('!QH', t, len(d)) + d)


def read(path):
    data, off, out = open(path, 'rb').read(), 4, []
    if struct.unpack_from('!I', data)[0]:
        raise RuntimeError('the receiver itself lost packets')
    while off < len(data):
        t, n = struct.unpack_from('!QH', data, off)
        out.append((t, data[off + 10:off + 10 + n]))
        off += 10 + n
    return out


def play(part):
    end, what, from_file, events = PARTS[part]
    ns = {x: f'mcrsrc{os.getpid()}{x}' for x in 'MRO'}
    procs, children = [], []

    def run(x, *cmd, **kw):
        return subprocess.run(['ip', 'netns', 'exec', ns[x], *cmd], check=True, capture_output=True, text=True, **kw).stdout

    def inside(x, f, *args):
        """Run f in a child process in namespace x."""
        pid = os.fork()
        if pid == 0:
            code = 1
            try:
                os.setns(os.open(f'/run/netns/{ns[x]}', os.O_RDONLY))
                f(*args)
                code = 0
            finally:
                os._exit(code)
        children.append(pid)

    def make():
        run('R', 'ip', 'link', 'add', 'eth0', 'type', 'veth', 'peer', 'name', 'port', 'netns', ns['M'])
        run('M', 'ip', 'link', 'set', 'port', 'master', 'br0', 'up')
        run('R', 'ip', 'link', 'set', 'eth0', 'up')

    with tempfile.TemporaryDirectory() as tmp:
        def ctl(*args):
            return run('R', f'{BIN}/mcrctl', '--socket-path', f'{tmp}/sock', *args)

        def add(name, a, port, b):
            ctl('add', '--name', name, '--input-interface', 'eth0', '--input-group', a, '--input-port', str(port), '--outputs', f'{b}:{port}:eth1')

        def workers():
            return [w['pid'] for w in json.loads(ctl('list-workers'))['Workers']]

        def usage():
            """{process: (resident KB, open files)}"""
            out = {}
            for name, pids in ('supervisor', [mcrd()]), ('workers', workers()):
                kb = files = 0
                for p in pids:
                    kb += int(re.search(r'VmRSS:\s+(\d+)', open(f'/proc/{p}/status').read())[1])
                    files += len(os.listdir(f'/proc/{p}/fd'))
                out[name] = (kb, files)
            return out

        def mcrd():
            return procs[0].pid  # `ip netns exec` becomes the program

        try:
            for x in 'MRO':
                subprocess.run(['ip', 'netns', 'add', ns[x]], check=True)
                run(x, 'sysctl', '-qw', 'net.ipv6.conf.default.disable_ipv6=1', 'net.ipv4.conf.all.rp_filter=1', 'net.ipv4.conf.default.rp_filter=1')
                run(x, 'ip', 'link', 'set', 'lo', 'up')
            run('M', 'ip', 'link', 'add', 'br0', 'type', 'bridge', 'mcast_snooping', '0')
            run('M', 'ip', 'link', 'set', 'br0', 'up')
            for i in range(3):
                for n in range(SENSORS[i]):
                    run('M', 'ip', 'addr', 'add', f'10.30.{i}.{n + 1}/16', 'dev', 'br0')
            make()
            run('R', 'ip', 'link', 'add', 'eth1', 'type', 'veth', 'peer', 'name', 'office', 'netns', ns['O'])
            run('R', 'ip', 'addr', 'add', '10.50.0.1/24', 'dev', 'eth1')
            run('O', 'ip', 'addr', 'add', '10.50.0.2/24', 'dev', 'office')
            run('R', 'ip', 'link', 'set', 'eth1', 'up')
            run('O', 'ip', 'link', 'set', 'office', 'up')
            for x, there in ('M', '10.50.0.2'), ('R', '10.30.0.1'), ('O', '10.30.0.1'):
                if subprocess.run(['ip', '-n', ns[x], 'route', 'get', there], capture_output=True).returncode == 0:
                    raise RuntimeError(f'{x} has a route to {there}')

            log = open(f'{tmp}/log', 'w+')
            args = []
            if from_file:
                rules = [{'name': STREAMS[i], 'input': {'interface': 'eth0', 'group': group(0, i), 'port': 5000 + i},
                          'outputs': [{'interface': 'eth1', 'group': group(1, i), 'port': 5000 + i}]} for i in range(3)]
                json.dump({'rules': rules}, open(f'{tmp}/c.json5', 'w'))
                args = ['--config', f'{tmp}/c.json5']
            procs.append(subprocess.Popen(['ip', 'netns', 'exec', ns['R'], f'{BIN}/mcrd', 'supervisor', '--control-socket-path', f'{tmp}/sock', *args],
                                          stdout=log, stderr=log))
            while not os.path.exists(f'{tmp}/sock'):
                time.sleep(0.05)
            if not from_file:
                for i in range(3):
                    add(STREAMS[i], group(0, i), 5000 + i, group(1, i))
            time.sleep(1)

            plan = schedule(what, end)
            start = time.monotonic_ns() + int(1e9)
            until = start + int((end + 1.5) * 1e9)

            def office():
                receive(listener(1, lambda g: socket.inet_aton(g) + socket.inet_aton('10.50.0.2')), until, f'{tmp}/office')

            def kernel():
                n = socket.if_nametoindex('eth0')
                receive(listener(0, lambda g: socket.inet_aton(g) + socket.inet_aton('0.0.0.0') + struct.pack('=i', n)), until, f'{tmp}/kernel')

            inside('O', office)
            if not events:
                inside('R', kernel)
            inside('M', generate, plan, start)
            did, said, size0 = [], [], os.path.getsize(f'{tmp}/log')
            for t, event in events:
                time.sleep(max(0, start / 1e9 + t - time.monotonic()))
                if event == 'kill':
                    said.append('worker-stats before: ' + ' '.join(ctl('worker-stats').split()))
                    victims = workers()
                did.append(time.monotonic_ns())
                if event == 'kill':
                    for p in victims:
                        os.kill(p, signal.SIGKILL)
                elif event == 'change':
                    if len(did) % 2:
                        add('new', '239.30.0.9', 5009, '239.30.1.9')
                    else:
                        ctl('remove', '--name', 'new')
                elif event == 'delete':
                    run('R', 'ip', 'link', 'del', 'eth0')
                elif event == 'make':
                    make()
                elif event.startswith('link'):
                    run('M', 'ip', 'link', 'set', 'port', event.split()[1])
                elif event == 'many':
                    for k in range(501):
                        if k % 100 == 0:
                            said.append(f'after {2 * k} changes, (resident KB, open files): {usage()}')
                        if k < 500:
                            add('new', '239.30.0.9', 5009, '239.30.1.9')
                            ctl('remove', '--name', 'new')
                    said.append(f'{(time.monotonic_ns() - did[0]) / 1e9:.0f} s for them')
            for pid in children:
                if os.waitpid(pid, 0)[1]:
                    raise RuntimeError('a generator or receiver failed')
            children.clear()
            if any(e == 'kill' for _, e in events):
                said.append('worker-stats after: ' + ' '.join(ctl('worker-stats').split()))
            if end >= 60 and not events:  # a shorter part is mostly the messages of the start
                said.append(f'log: {(os.path.getsize(f"{tmp}/log") - size0) / (end + 2.5) * 86400 / 1e6:.1f} MB a day at this pace')
            log.seek(0)
            text = log.read()
            if os.environ.get('LOG'):
                open(f'{os.environ["LOG"]}/{part.replace(" ", "_").replace(",", "")}.log', 'w').write(text)
            said += ['log: ' + ln[:230] for ln in text.splitlines() if re.search(r'\[(Warning|Error|Critical)\]|"level":"(Warning|Error|Critical)"', ln)][:8]
            report(part, plan, events, did, start, read(f'{tmp}/office'), None if events else len(read(f'{tmp}/kernel')), said)
        finally:
            for p in children:
                try:
                    os.kill(p, signal.SIGKILL)
                    os.waitpid(p, 0)
                except (ProcessLookupError, ChildProcessError):
                    pass
            for p in procs:
                p.terminate()
                p.wait(timeout=20)
            for x in 'MRO':
                subprocess.run(['ip', 'netns', 'del', ns[x]], check=False)


def report(part, plan, events, did, start, office, kernel, said):
    print(f'\n## {part}')
    sent, seq = {}, {}
    for t, i, n in plan:
        q = seq.get((i, n), 0)
        seq[i, n] = q + 1
        sent[i, n, q] = start + int(t * 1e9)
    got, last, changed = {}, {}, 0
    twice, order, delay = [0] * 3, [0] * 3, [[], [], []]
    for t, data in office:
        at, i, n, q = HEAD.unpack_from(data)
        if (i, n, q) not in sent or data[HEAD.size:] != body(i, n, q):
            changed += 1
            continue
        if (i, n, q) in got:
            twice[i] += 1
            continue
        got[i, n, q] = t
        delay[i].append((t - at) / 1e6)
        order[i] += q < last.get((i, n), -1)
        last[i, n] = max(q, last.get((i, n), -1))
    print(f'  changed: {changed}' + ('' if kernel is None else f'; without MCR the kernel gave a program on the MCR host {kernel} packets'))
    for i, name in enumerate(STREAMS):
        mine = [k for k in sent if k[0] == i]
        if not mine:
            continue
        lost = [k for k in mine if k not in got]
        d = sorted(delay[i])
        text = f'  {name}: lost {len(lost)} of {len(mine)}, twice {twice[i]}, out of order {order[i]}'
        if d:
            text += f'; delay ms: median {d[len(d) // 2]:.2f}, 99% {d[int(len(d) * .99)]:.2f}, worst {d[-1]:.2f}'
        print(text)
        names = [e for _, e in events]
        if names and names[0] not in ('change', 'many'):
            back = [t for k, t in got.items() if k[0] == i and sent[k] > did[-1]]
            print(f'    lost before "{names[0]}": {sum(sent[k] < did[0] for k in lost)}; ' + (
                f'first packet {(min(back) - did[-1]) / 1e6:.0f} ms after "{names[-1]}"; lost after that: {sum(sent[k] > min(back) for k in lost)}'
                if back else f'NO packet after "{names[-1]}"'))
        elif lost:
            print('    lost at (s):', [round((sent[k] - start) / 1e9, 2) for k in lost[:12]])
    for s in said:
        print('   ', s)
    sys.stdout.flush()


parts = sys.argv[2:] or list(PARTS)
if len(parts) == 1:
    play(parts[0])
else:
    runs = [subprocess.Popen([sys.executable, __file__, BIN, p], stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True) for p in parts]
    for r in runs:
        print(r.communicate()[0], end='')
