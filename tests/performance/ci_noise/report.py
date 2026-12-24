#!/usr/bin/env python3
"""Summarise the CSV files of measure.py, one from each machine, as Markdown.

usage: report.py <file.csv>...

"False alarm" is a difference between A and B, which are the same binary. For
k rounds it is the median of the k values of B against that of A. Each group of
k rounds that follow each other is one sample. These groups overlap, so the
number of samples that do not depend on each other is much smaller.
"""
import csv
import json
import os
import sys
from statistics import median

files = sys.argv[1:]
data = {}
for path in files:
    rows = [{k: v if k == 'binary' else float(v) for k, v in r.items()} for r in csv.DictReader(open(path))]
    data[os.path.basename(path).removesuffix('.csv')] = rows


def values(rows, fan, key, binary=None):
    return [r[key] for r in rows if r['fan'] == fan and binary in (None, r['binary'])]


def groups(xs, k):
    return [xs[i:i + k] for i in range(len(xs) - k + 1)]


for fan in 50, 1:
    print(f'\n## {fan} output{"s" if fan > 1 else ""}\n')
    print('| Machine | Runs | Lowest | Median | Highest | Lowest best-of-3 | CPU ns per copy, lowest to highest | Busy, median | Waiting, most | Softirq, median | Steal, most |')
    print('| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |')
    for name, rows in data.items():
        x, cost = values(rows, fan, 'rate'), values(rows, fan, 'cost_ns')
        best = min((max(g) for g in groups(x, 3)), default=max(x))
        print(f'| {name} | {len(x)} | {min(x):,.0f} | {median(x):,.0f} | {max(x):,.0f} | {best:,.0f} '
              f'| {min(cost):.0f} to {max(cost):.0f} | {median(values(rows, fan, "busy")):.0%} | {max(values(rows, fan, "wait")):.0%} '
              f'| {median(values(rows, fan, "softirq")):.0%} | {max(values(rows, fan, "steal")):.1%} |')
    print('\nRates are copies/s. Largest false alarm, A against B on one machine:\n')
    print('| Rounds | Rate | CPU time per copy |')
    print('| --- | --- | --- |')
    for k in 1, 3, 5, 10:
        worst = {}
        for key in 'rate', 'cost_ns':
            worst[key] = max((abs(median(b) / median(a) - 1) for rows in data.values()
                              for a, b in zip(groups(values(rows, fan, key, 'A'), k), groups(values(rows, fan, key, 'B'), k))),
                             default=None)
        if None not in worst.values():
            print(f'| {k} | {worst["rate"]:.1%} | {worst["cost_ns"]:.1%} |')

print('\n## System calls per copy, 50 outputs, low rate\n')
print('| Machine | Binary | Sends | All others |')
print('| --- | --- | --- | --- |')
for path, name in zip(files, data):
    if not os.path.exists(path + '.calls.json'):
        continue
    for binary, table in json.load(open(path + '.calls.json')).items():
        sends = sum(v for k, v in table.items() if k.startswith('send'))
        print(f'| {name} | {binary} | {sends:.4f} | {sum(table.values()) - sends:.4f} |')
