#!/usr/bin/env python3
"""Tables and plots from a campaign.py results file.

usage: ./report.py <results file> [plot directory]

Prints Markdown tables: the highest rate with no loss, and the delay. With a
plot directory, also writes capacity-{light,dark}.svg and
delay-{light,dark}.svg (needs matplotlib). A rate is the median of the last 3
rounds. "at least": the relay lost nothing at the highest rate that the
generator could send.
"""
import re
import statistics as st
import sys
from collections import defaultdict

MODES = {'republish': 'Republish', 'route': 'Republish with a multicast route', 'forward': 'Forward'}
KINDS = [('udp', 128), ('udp', 1400), ('esp', 1400)]
FANS = (1, 3, 8)

rate, delay = defaultdict(list), defaultdict(list)
for line in open(sys.argv[1]):
    f = dict(re.findall(r'(\w+)=(\S+)', line))
    if line.startswith('rate '):
        rate[f['proto'], int(f['size']), int(f['fanout']), f['mode']].append((int(f['pps']), f['limit']))
    elif line.startswith('delay '):
        delay[int(f['fanout']), int(f['rate'])].append(f)


def value(key):
    """(median packets/s, whether the generator set the limit)"""
    last = rate[key][-3:]
    return st.median(p for p, _ in last), any(limit == 'generator' for _, limit in last)


def text(key, gbit=True):
    if not rate[key]:
        return 'not measured'
    pps, atleast = value(key)
    out = ('at least ' if atleast else '') + f'{round(pps / 1e4) * 10:,}k'
    return out + (f' ({pps * key[2] * (key[1] + 14) * 8 / 1e9:.1f} Gbit/s)' if gbit else '')


print('| Packets | Outputs | ' + ' | '.join(MODES.values()) + ' |\n| --- | --- | --- | --- | --- |')
for kind in KINDS:
    for fan in FANS:
        print(f'| {kind[0].upper()}, {kind[1]:,} bytes | {fan} | '
              + ' | '.join(text((*kind, fan, m)) for m in MODES) + ' |')

print('\n| Outputs | Packets/s | Median | 90th percentile | 99th percentile | Trials with loss |\n| --- | --- | --- | --- | --- | --- |')
points = defaultdict(list)
for (fan, _), fs in sorted(delay.items()):
    med = {k: st.median(float(f[k]) for f in fs) for k in ('pps', 'p50', 'p90', 'p99')}
    points[fan].append(med)
    print(f"| {fan} | {round(med['pps'] / 1e3):,}k | {med['p50']:.1f} µs | {med['p90']:.1f} µs | "
          f"{med['p99']:.1f} µs | {sum(int(f['lost']) > 0 for f in fs)} of {len(fs)} |")

print()
for key, v in sorted(rate.items()):
    p = [x for x, _ in v][-3:]
    spread = (max(p) - min(p)) / st.median(p) if st.median(p) else 1
    if len(p) < 3 or spread > 0.1:
        print('NOT SETTLED:', *key, f'rounds={len(v)} last 3 differ by {spread:.0%}')

if len(sys.argv) < 3:
    sys.exit()

import matplotlib
matplotlib.use('svg')
import matplotlib.pyplot as plt
from matplotlib.ticker import FuncFormatter

THEMES = {
    'light': {'surface': '#ffffff', 'ink': '#191919', 'ink2': '#666666', 'grid': '#e4e4e4',
              'series': ['#257de0', '#f47230', '#00b894']},
    'dark': {'surface': '#0d1117', 'ink': '#efefef', 'ink2': '#9c9c9c', 'grid': '#2a2f37',
             'series': ['#338ced', '#e76624', '#00a888']},
}


def style(ax, t):
    ax.set_facecolor('none')
    ax.grid(axis='y', color=t['grid'], lw=0.8)
    ax.set_axisbelow(True)
    for side in ('top', 'left', 'right'):
        ax.spines[side].set_visible(False)
    ax.spines['bottom'].set_color(t['grid'])
    ax.tick_params(length=0, colors=t['ink2'], labelsize=9)


def save(fig, name):
    fig.savefig(f'{sys.argv[2]}/{name}.svg', transparent=True, metadata={'Date': None})
    plt.close(fig)


plt.rcParams.update({'svg.fonttype': 'path', 'svg.hashsalt': 'mcr', 'font.family': 'DejaVu Sans'})
for theme, t in THEMES.items():
    fig, axes = plt.subplots(1, 3, figsize=(11.5, 4.2), sharey=True)
    for ax, kind in zip(axes, KINDS):
        style(ax, t)
        for i, (mode, name) in enumerate(MODES.items()):
            for x, fan in enumerate(FANS):
                if not rate[(*kind, fan, mode)]:
                    continue
                pps, atleast = value((*kind, fan, mode))
                at = x + (i - 1) * 0.28
                ax.bar(at, pps / 1e6, 0.25, color=t['series'][i], label=name if x == 0 else None)
                ax.annotate(('≥' if atleast else '') + f'{pps / 1e6:.2f}', (at, pps / 1e6), (0, 3),
                            textcoords='offset points', ha='center', fontsize=7, color=t['ink2'])
        ax.set_xticks(range(len(FANS)), FANS)
        ax.set_xlabel('Outputs for each packet', color=t['ink2'], fontsize=9)
        ax.set_title(f'{kind[0].upper()}, {kind[1]:,} bytes', color=t['ink'], fontsize=10, loc='left')
        ax.yaxis.set_major_formatter(FuncFormatter(lambda v, _: f'{v:.1f}'))
    axes[0].set_ylabel('Million packets/s', color=t['ink2'], fontsize=9)
    handles, labels = axes[0].get_legend_handles_labels()
    fig.legend(handles, labels, loc='lower left', bbox_to_anchor=(0.01, 0.84), ncols=3, frameon=False,
               labelcolor=t['ink'], fontsize=9, handlelength=1, handleheight=1)
    fig.suptitle('Highest rate that one worker relays with no loss', x=0.017, y=0.985, ha='left',
                 color=t['ink'], fontsize=12, weight='bold')
    fig.tight_layout(rect=(0, 0, 1, 0.9))
    save(fig, f'capacity-{theme}')

    fig, axes = plt.subplots(1, 2, figsize=(10, 3.8))
    for ax, fan in zip(axes, (1, 8)):
        style(ax, t)
        xs = [p['pps'] / 1e3 for p in points[fan]]
        for i, (k, name) in enumerate((('p50', 'Median'), ('p90', '90th percentile'))):
            ax.plot(xs, [p[k] for p in points[fan]], color=t['series'][i], lw=2, marker='o', ms=7,
                    mec=t['surface'], mew=1.5, label=name, clip_on=False, solid_capstyle='round')
        ax.set_ylim(bottom=0)
        ax.set_xlim(left=0)
        ax.xaxis.set_major_formatter(FuncFormatter(lambda v, _: f'{v:,.0f}'))
        ax.set_xlabel('Thousand packets/s', color=t['ink2'], fontsize=9)
        ax.set_title(f"{fan} output{'s' if fan > 1 else ''}", color=t['ink'], fontsize=10, loc='left')
    axes[0].set_ylabel('Delay to the last copy, µs', color=t['ink2'], fontsize=9)
    handles, labels = axes[0].get_legend_handles_labels()
    fig.legend(handles, labels, loc='lower left', bbox_to_anchor=(0.01, 0.83), ncols=2, frameon=False,
               labelcolor=t['ink'], fontsize=9)
    fig.suptitle('Delay as the load increases (Republish, ESP, 1,400 bytes)', x=0.017, y=0.985, ha='left',
                 color=t['ink'], fontsize=12, weight='bold')
    fig.tight_layout(rect=(0, 0, 1, 0.9))
    save(fig, f'delay-{theme}')
