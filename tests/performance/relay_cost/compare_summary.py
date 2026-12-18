"""Summarise a compare.sh output directory: medians per relay.

usage: python3 compare_summary.py <outdir>
"""
import os
import re
import statistics as st
import sys
from collections import defaultdict

LINE = re.compile(r'relay=(\S+) fanout=(\d+) batch=(\d+) rate=(\d+) sent=(\d+) relayed=(\d+) '
                  r'cpu_ns_per_pkt=(\d+)(?: gen_pps=(\d+))?(?:.*? per_pkt: (.*))?')


def parse(path):
    rows = defaultdict(lambda: defaultdict(list))
    if not os.path.exists(path):
        return rows
    for line in open(path):
        m = LINE.search(line)
        if not m:
            continue
        relay, fan, batch, rate, sent, relayed, cpu, gen, rest = m.groups()
        fan, rate, sent, relayed = int(fan), int(rate), int(sent), int(relayed)
        arrival = 'even' if batch == '1' else 'burst'
        r = rows[(fan, arrival, rate, relay.removeprefix('mcrd-'))]
        r['delivered'].append(100 * relayed / max(sent * fan, 1))
        r['cpu'].append(int(cpu))
        if gen:
            r['gen'].append(int(gen))
        lat = re.search(r'lat_us p50=([\d.]+) p90=([\d.]+) p99=([\d.]+)', line)
        if lat:
            r['p50'].append(float(lat.group(1)))
            r['p90'].append(float(lat.group(2)))
            r['p99'].append(float(lat.group(3)))
        drops = re.search(r'capture=(\d+)', line)
        if drops:
            r['capture'].append(100 * int(drops.group(1)) / max(sent, 1))
        c = dict(kv.split('=') for kv in (rest or '').split() if '=' in kv)
        if 'instructions:u' in c:
            r['insn'].append(float(c['instructions:u']) + float(c.get('instructions:k', 0)))
            r['insn_k'].append(float(c.get('instructions:k', 0)))
            r['cyc'].append(float(c['cycles:u']) + float(c.get('cycles:k', 0)))
    return rows


def table(rows, metric, title, fmt):
    relays = list(dict.fromkeys(k[3] for k in rows))
    keys = sorted({k[:3] for k in rows}, key=lambda k: (k[0], k[1], k[2] or 10**9))
    if not any(rows[k + (r,)][metric] for k in keys for r in relays if k + (r,) in rows):
        return
    print(f'\n{title}')
    print(f"{'fan':>3} {'arrival':<6} {'rate':>6}" + ''.join(f'{r:>11}' for r in relays))
    for k in keys:
        rate = 'sat' if k[2] == 0 else f'{k[2] // 1000}k'
        cells = []
        for r in relays:
            v = rows.get(k + (r,), {}).get(metric)
            cells.append(fmt.format(st.median(v)) if v else f"{'-':>11}")
        print(f'{k[0]:>3} {k[1]:<6} {rate:>6}' + ''.join(cells))


out = sys.argv[1]
cost = parse(os.path.join(out, 'cost.txt'))
table(cost, 'insn', 'Instructions per input packet, user + kernel (median)', '{:>11.0f}')
table(cost, 'insn_k', 'Of which kernel (median)', '{:>11.0f}')
table(cost, 'cyc', 'Cycles per input packet, user + kernel (median)', '{:>11.0f}')
table(cost, 'cpu', 'CPU ns per input packet (median; moves with host load)', '{:>11.0f}')
table(cost, 'delivered', '% of copies delivered (median; moves with host load)', '{:>10.1f}%')
rate = parse(os.path.join(out, 'rate.txt'))
table(rate, 'delivered', '% of copies delivered, counted on the output device (median)', '{:>10.1f}%')
table(rate, 'capture', 'Capture drops counted by mcrd, % of packets sent (median)', '{:>10.2f}%')
table(rate, 'gen', 'Rate the generator achieved, packets/s (median)', '{:>11.0f}')
delay = parse(os.path.join(out, 'delay.txt'))
table(delay, 'p50', 'Delay through the relay, median, microseconds (median of trials)', '{:>11.1f}')
table(delay, 'p90', 'Delay, 90th percentile, microseconds (median of trials)', '{:>11.1f}')
table(delay, 'p99', 'Delay, 99th percentile, microseconds (median of trials; host noise)', '{:>11.1f}')
base = os.path.join(out, 'baseline.txt')
if os.path.exists(base):
    print('\nbaseline_test.sh: packets matched by the first relay, per trial')
    res = defaultdict(list)
    for line in open(base):
        m = re.search(r'build=(\S+) rate=(\d+) .*?matched: (\d+)', line)
        if m:
            res[(int(m.group(2)), m.group(1))].append(100 * int(m.group(3)) / (int(m.group(2)) * 5))
    for (r, b), v in sorted(res.items()):
        print(f'{r // 1000:>4}k {b:<4} ' + ' '.join(f'{x:6.1f}%' for x in v))
