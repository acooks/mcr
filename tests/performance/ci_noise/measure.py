#!/usr/bin/env python3
"""Measure how much MCR's speed varies on one machine.

Purpose:     find out which pass limits a CI performance test can have. This is
             an experiment, not a test: it has no pass mark.
Method:      run two copies of mcrd in turns (A B B A ...). If they are the same
             binary, each difference between A and B is a false alarm.
Measures:    for 1 and for 50 outputs, with more packets offered than MCR can
             relay:
             - rate: copies/s, from the kernel's counter of the output interface
             - cost: CPU time of the worker for each copy, in ns
             - busy, wait: the part of the time that the worker ran, and that it
               was ready but another program had the CPU
             - softirq: the part of the CPU's time in kernel network work, which
               can be missing from the CPU time of the worker
             - steal: the part of the time that the hypervisor took the CPU
             And once for each binary, at a low rate: system calls for each copy.
Not checked: the content of the copies, and lost packets.

usage (root):  measure.py <dir of A> <dir of B> <rounds> <out.csv> [--no-calls]
The directories have mcrd; mcrgen and mcrctl are taken from A. Each round takes about 20 s.
Needs iproute, taskset and strace.
Each run has a network namespace of its own. report.py reads the CSV file.
"""
import csv
import glob
import json
import os
import re
import subprocess
import sys
import tempfile
import time

A, B, ROUNDS, OUT = sys.argv[1], sys.argv[2], int(sys.argv[3]), sys.argv[4]
CPUS = sorted(os.sched_getaffinity(0))
# Neighbours are often two threads of one core, so the generator is 2 away.
RELAY, GEN = CPUS[0], CPUS[2 % len(CPUS)]
WARM, WINDOW = 0.5, 3.0
# Offered load. 'burst' sends as fast as it can.
LOAD = {1: ['--mode', 'burst'], 50: ['--rate', '60000']}
NS = f'mcrnoise{os.getpid()}'


def ip(*args):
    subprocess.run(['ip', *args], check=True)


def start(cpu, cmd, **kw):
    return subprocess.Popen(['ip', 'netns', 'exec', NS, 'taskset', '-c', str(cpu), *cmd], **kw)


def copies():
    out = subprocess.run(['ip', '-n', NS, '-s', '-j', 'link', 'show', 'lo'], check=True, capture_output=True)
    return json.loads(out.stdout)[0]['stats64']['tx']['packets']


def sched_ns(pid):
    """(time on a CPU, time ready but not on a CPU) of all threads of <pid>"""
    rows = [open(f).read().split() for f in glob.glob(f'/proc/{pid}/task/*/schedstat')]
    return sum(int(r[0]) for r in rows), sum(int(r[1]) for r in rows)


def cpu_ticks(cpu):
    """(all, softirq, stolen) clock ticks of <cpu>"""
    for line in open('/proc/stat'):
        if line.startswith(f'cpu{cpu} '):
            ticks = [int(x) for x in line.split()[1:9]]
            return sum(ticks), ticks[6], ticks[7]
    raise RuntimeError(f'no cpu{cpu} in /proc/stat')


def wait_for(what, condition):
    end = time.monotonic() + 10
    while time.monotonic() < end:
        value = condition()
        if value:
            return value
        time.sleep(0.02)
    raise RuntimeError(f'timeout: {what}')


class Relay:
    """mcrd in a new namespace, with one worker and one rule"""

    def __init__(self, directory, fan):
        self.tmp = tempfile.TemporaryDirectory()
        ip('netns', 'add', NS)
        ip('-n', NS, 'link', 'set', 'lo', 'up')
        ip('-n', NS, 'link', 'add', 'in0', 'type', 'veth', 'peer', 'name', 'gen0')
        ip('-n', NS, 'addr', 'add', '10.0.0.1/24', 'dev', 'gen0')
        for dev in 'in0', 'gen0':
            ip('-n', NS, 'link', 'set', dev, 'up')
        sock, self.log = f'{self.tmp.name}/s', open(f'{self.tmp.name}/log', 'w+')
        self.proc = start(RELAY, [f'{directory}/mcrd', 'supervisor', '--control-socket-path', sock],
                          stdout=self.log, stderr=subprocess.STDOUT)
        wait_for('control socket', lambda: os.path.exists(sock))
        # Not from a configuration file: mcrd then starts a worker for the
        # output interface too. It gets every copy from lo and halves the rate.
        outputs = ','.join(f'239.10.10.{i}:{5000 + i}:lo' for i in range(1, fan + 1))
        start(RELAY, [f'{A}/mcrctl', '--socket-path', sock, 'add', '--input-interface', 'in0', '--input-group', '239.1.1.1',
                      '--input-port', '5001', '--outputs', outputs], stdout=subprocess.DEVNULL).wait()
        self.worker = wait_for('capture', self.capturing)

    def capturing(self):
        found = re.findall(r'\[Worker (\d+)\][^\n]*capture: receive ring', open(self.log.name).read())
        if len(found) > 1:
            raise RuntimeError(f'{len(found)} workers, not 1')
        return found and int(found[0])

    def __enter__(self):
        return self

    def __exit__(self, *_):
        self.proc.terminate()
        self.proc.wait(timeout=20)
        subprocess.run(['ip', 'netns', 'del', NS], check=False)
        self.tmp.cleanup()


def generator(*args):
    return start(GEN, [f'{A}/mcrgen', '--interface', '10.0.0.1', '--group', '239.1.1.1', '--port', '5001',
                       '--size', '1400', '--quiet', *args], stdout=subprocess.DEVNULL)


def rate(directory, fan):
    with Relay(directory, fan) as relay:
        gen = generator(*LOAD[fan])
        try:
            wait_for('first copy', copies)
            time.sleep(WARM)
            t0, n0, c0, s0 = time.monotonic(), copies(), sched_ns(relay.worker), cpu_ticks(RELAY)
            time.sleep(WINDOW)
            t1, n1, c1, s1 = time.monotonic(), copies(), sched_ns(relay.worker), cpu_ticks(RELAY)
        finally:
            gen.kill()
            gen.wait()
    n = n1 - n0
    if n == 0:
        raise RuntimeError('no copies in the window')
    ns, ticks = (t1 - t0) * 1e9, max(1, s1[0] - s0[0])
    return {'rate': round(n / (t1 - t0)), 'cost_ns': round((c1[0] - c0[0]) / n, 1),
            'busy': round((c1[0] - c0[0]) / ns, 3), 'wait': round((c1[1] - c0[1]) / ns, 3),
            'softirq': round((s1[1] - s0[1]) / ticks, 3), 'steal': round((s1[2] - s0[2]) / ticks, 4)}


def calls(directory, fan=50, count=400):
    """{system call: number for each copy} at a low rate"""
    with Relay(directory, fan) as relay:
        table = f'{relay.tmp.name}/calls'
        trace = subprocess.Popen(['strace', '-f', '-c', '-U', 'name,calls', '-o', table, '-p', str(relay.worker)],
                                 stderr=subprocess.PIPE, text=True)
        trace.stderr.readline()  # "Process ... attached"
        time.sleep(0.2)
        before = copies()
        generator('--rate', '200', '--count', str(count)).wait()
        time.sleep(0.5)
        sent = copies() - before
        trace.send_signal(2)
        trace.wait()
        if sent != count * fan:
            raise RuntimeError(f'{sent} copies of {count * fan} at a low rate')
        rows = [line.split() for line in open(table)]
        return {r[0]: int(r[1]) / sent for r in rows if len(r) == 2 and r[1].isdigit() and r[0] != 'total'}


def main():
    # First, so that a missing strace shows at once.
    if '--no-calls' not in sys.argv:
        table = {name: calls(d) for name, d in (('A', A), ('B', B))}
        with open(OUT + '.calls.json', 'w') as f:
            json.dump(table, f, indent=1)
    with open(OUT, 'w', newline='') as f:
        out = csv.DictWriter(f, ['round', 'binary', 'fan', 'rate', 'cost_ns', 'busy', 'wait', 'softirq', 'steal'])
        out.writeheader()
        for i in range(ROUNDS):
            for name in ('AB', 'BA')[i % 2]:
                for fan in LOAD:
                    out.writerow({'round': i, 'binary': name, 'fan': fan, **rate({'A': A, 'B': B}[name], fan)})
                    f.flush()
            print(f'round {i + 1} of {ROUNDS}', file=sys.stderr, flush=True)


main()
