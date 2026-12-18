"""Median CPU ns per input packet (and % relayed at saturation) per relay."""
import re
import statistics as st
import sys
from collections import defaultdict

rows = defaultdict(list)
for line in open(sys.argv[1]):
    m = re.search(r'relay=(\S+) fanout=(\d+) batch=(\d+) rate=(\d+) sent=(\d+) '
                  r'relayed=(\d+) cpu_ns_per_pkt=(\d+)', line)
    if m:
        relay, fan, batch, rate, sent, relayed, cpu = m.groups()
        fan, rate = int(fan), int(rate)
        if rate == 0:
            rows[(fan, 'saturation', relay)].append(100 * int(relayed) / (int(sent) * fan))
        else:
            shape = f"{'even' if batch == '1' else 'bursts'} {rate // 1000}k"
            rows[(fan, shape, relay)].append(int(cpu))
relays = list(dict.fromkeys(k[2] for k in rows))
print(f"{'fan':>3}  {'arrival':<12}" + ''.join(f'{r:>12}' for r in relays))
for fan in sorted({k[0] for k in rows}):
    for shape in ['even 10k', 'even 50k', 'bursts 10k', 'bursts 50k', 'saturation']:
        vals = [rows.get((fan, shape, r)) for r in relays]
        if not any(vals):
            continue
        unit = '%' if shape == 'saturation' else ''
        print(f'{fan:>3}  {shape:<12}' + ''.join(
            f'{st.median(v):>11.0f}{unit or " "}' if v else ' ' * 12 for v in vals))
