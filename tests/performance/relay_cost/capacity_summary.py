#!/usr/bin/env python3
"""Median, lowest and highest of the rounds in a capacity.sh output file."""
import re
import statistics as st
import sys
from collections import defaultdict

rows = defaultdict(list)
for line in open(sys.argv[1]):
    f = dict(re.findall(r'(\w+)=(\S+)', line))
    if 'pps' not in f:
        print('no result:', line.strip())
        continue
    rows[(f['proto'], int(f['size']), int(f['fanout']), f['mode'])].append(f)
print(f"{'proto':<5} {'size':>5} {'fan':>3} {'mode':<10} {'kpps':>6} {'(low-high)':>13} {'Mcopies/s':>9} {'Gbit/s out':>10}")
for (proto, size, fan, mode), fs in rows.items():
    k = [int(f['pps']) / 1e3 for f in fs]
    limit = ' generator limit' if any(f['limit'] == 'generator' for f in fs) else ''
    print(f"{proto:<5} {size:>5} {fan:>3} {mode:<10} {st.median(k):>6.0f} {f'({min(k):.0f}-{max(k):.0f})':>13} "
          f"{st.median(k) * fan / 1e3:>9.2f} {st.median(float(f['gbps']) for f in fs):>10.2f}{limit}")
