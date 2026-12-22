#!/usr/bin/env python3
"""Measure the figures of PERFORMANCE.md on reserved CPUs.

usage: ./reserve.sh 4-7 ./campaign.py <mcrd> <results file> [setup number ...]    (calls sudo)

Phase 1: the highest rate with no loss (capacity.py) for 27 setups. Phase 2:
the delay of Republish at 10% to 90% of that rate, fan-out 1 and 8.

Before each measurement it waits until the CPUs of the relay and generator
cores have been nearly idle for QUIET_S seconds. A setup that other programs
disturb goes to the back of the queue. Each result is appended to the results
file at once, with the time and the load: start it again to continue.

A setup is done after 3 rounds if they agree within 10% ((highest - lowest)
/ median). If not, it gets up to 3 more rounds, and is done when the last 3
agree. All rounds stay in the file. report.py reports the setups that did
not settle. The delay setups get 3 rounds and no such test.
"""
import os
import re
import statistics as st
import subprocess
import sys
import time

MCRD, OUT = os.path.realpath(sys.argv[1]), os.path.realpath(sys.argv[2])
if 'CGROUP' not in os.environ:
    sys.exit('run this under reserve.sh: other programs on the CPUs cause loss')
os.chdir(os.path.dirname(os.path.abspath(__file__)))
QUIET_S = int(os.environ.get('QUIET_S', '5'))
CPUS = os.environ.get('CPUS', '4,5,6,7').split(',')
IDLE = 0.90
SETUPS = [(p, size, fan, mode) for p, size in (('udp', 128), ('udp', 1400), ('esp', 1400))
          for fan in (1, 3, 8) for mode in ('republish', 'route', 'forward')]
if sys.argv[3:]:
    SETUPS = [SETUPS[int(i)] for i in sys.argv[3:]]
LOADS = (0.10, 0.25, 0.50, 0.75, 0.90)


def say(*a):
    print(time.strftime('%T'), *a, flush=True)


def idle():
    out = {}
    for f in map(str.split, open('/proc/stat')):
        if f[0][3:] in CPUS and f[0].startswith('cpu'):
            t = list(map(int, f[1:9]))
            out[f[0]] = (t[3] + t[4], sum(t))
    return out


def wait_quiet():
    good, told = 0, False
    while good < QUIET_S:
        a = idle()
        time.sleep(5)
        b = idle()
        ok = all((b[c][0] - a[c][0]) / max(b[c][1] - a[c][1], 1) >= IDLE for c in a)
        good = good + 5 if ok else 0
        if not ok and not told:
            say('waiting for a quiet host, load', open('/proc/loadavg').read().split()[0])
            told = True


def rows(kind):
    if not os.path.exists(OUT):
        return []
    return [dict(re.findall(r'(\w+)=(\S+)', line)) for line in open(OUT) if line.startswith(kind + ' ')]


def rates(setup):
    return [int(f['pps']) for f in rows('rate')
            if (f['proto'], int(f['size']), int(f['fanout']), f['mode']) == setup]


def settled(v):
    return len(v) >= 3 and max(v[-3:]) - min(v[-3:]) <= 0.1 * st.median(v[-3:])


def measure(kind, setup, *extra):
    wait_quiet()
    load = open('/proc/loadavg').read().split()[0]
    r = subprocess.run(['sudo', '-E', 'unshare', '--net', 'python3', 'capacity.py', MCRD, *map(str, setup), *extra],
                       capture_output=True, text=True)
    if r.returncode == 75:
        say('disturbed:', kind, *setup)
        return
    if r.returncode:
        sys.exit(f'{kind} {setup} failed:\n{r.stdout}{r.stderr}')
    with open(OUT, 'a') as f:
        for line in r.stdout.splitlines():
            f.write(f'{kind} at={time.strftime("%FT%T")} load={load} {line}\n')
            say(kind, line)


while todo := [s for s in SETUPS if not settled(rates(s)) and len(rates(s)) < 6]:
    least = min(len(rates(s)) for s in todo)  # rounds stay level over the setups
    for s in todo:
        if len(rates(s)) == least:
            measure('rate', s)
say('rates done')

for _ in range(500):
    left = []
    for fan in (1, 8):
        setup = ('esp', 1400, fan, 'republish')
        n = sum(int(f['fanout']) == fan for f in rows('delay'))
        if rates(setup) and n < 3 * len(LOADS):
            left.append((n, setup))
    if not left:
        break
    _, setup = min(left)
    top = st.median(rates(setup)[-3:])
    measure('delay', setup, ','.join(str(round(top * x)) for x in LOADS))
say('done')
