#!/usr/bin/env python3
"""Compute per-run gas totals and median pvTLC plots from receipts."""
import argparse
import csv
import json
import hashlib
import re
from collections import defaultdict
from pathlib import Path
from statistics import median

parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument('--input', type=Path, default=Path('results/bls12-381/glamsterdam/fair_swap/fair_swap_gas.csv'))
parser.add_argument('--summary', type=Path, default=Path('results/bls12-381/glamsterdam/fair_swap/fair_swap_summary.csv'))
parser.add_argument('--tex', type=Path, default=Path('paper/pvgss.tex'), help='manuscript to update')
parser.add_argument('--summary-only', action='store_true', help='write CSV medians without updating the manuscript')
parser.add_argument('--baseline', type=Path, help='t=1 summary for the watcher-threshold comparison')
parser.add_argument('--comparison', type=Path, default=Path('results/bls12-381/glamsterdam/fair_swap/fair_swap_threshold_comparison.csv'))
args = parser.parse_args()
runs = defaultdict(dict)
with args.input.open(newline='') as f:
    for row in csv.DictReader(f):
        key = row['scheme'], int(row['n']), int(row['t']), int(row['run'])
        op = row['path'], row['operation']
        value = int(row['gas'])
        if value <= 0 or not row['tx_hash'].startswith('0x'):
            raise ValueError('expected measured positive receipt gas and a transaction hash')
        runs[key].setdefault(op, []).append(value)
if not runs:
    raise ValueError('empty experiment')
metadata = json.loads(args.input.with_suffix('.json').read_text())
if metadata.get('protocol') != 'pvTLC':
    raise ValueError('expected single-witness pvTLC measurements')
expected = {(scheme, n, n//2+1 if metadata['threshold_flag'] == 0 else metadata['threshold_flag'], run)
            for scheme in ['sss-exact', 'lsss-exact', 'sss-dual', 'lsss-dual']
            for n in metadata['watchers'] for run in range(1, metadata['repeats']+1)}
if set(runs) != expected:
    raise ValueError('incomplete experiment configurations')
values = defaultdict(list)
for (scheme, n, t, run), ops in runs.items():
    def one(path, op):
        v = ops.get((path, op), [])
        if len(v) != 1:
            raise ValueError(f'incomplete or duplicate run: {(scheme,n,t,run,path,op)}')
        return v[0]
    independent = ('optimistic', 'commit') in ops
    commit = one('optimistic' if independent else 'commitment', 'commit')
    lock = one('optimistic' if independent else 'commitment', 'lock')
    recovery_commit = one('recovery', 'commit') if independent else commit
    recovery_lock = one('recovery', 'lock') if independent else lock
    release = one('optimistic', 'release')
    watcher = ops.get(('recovery', 'watcher_open'), [])
    if len(watcher) != t:
        raise ValueError('recovery must contain exactly t accepted watcher transactions')
    recovered = one('recovery', 'release_recovered')
    complaint = one('recovery', 'complain')
    metrics = dict(commit=commit, lock=lock, release=release, complain=complaint,
                   watcher_open=median(watcher), watcher_open_total=sum(watcher),
                   release_recovered=recovered,
                   optimistic_total=commit+lock+release,
                   recovery_total=recovery_commit+recovery_lock+complaint+sum(watcher)+recovered)
    if ('failure', 'refund') in ops:
        metrics['refund'] = one('failure', 'refund')
    for op, gas in metrics.items():
        values[scheme,n,t,op].append(gas)
summary = {key: median(v) for key,v in values.items()}
args.summary.parent.mkdir(parents=True, exist_ok=True)
with args.summary.open('w', newline='') as f:
    w = csv.writer(f, lineterminator='\n')
    w.writerow(['scheme','n','t','operation','runs','median_gas','min_gas','max_gas'])
    for (scheme,n,t,op), samples in sorted(values.items()):
        w.writerow([scheme,n,t,op,len(samples),int(median(samples)),min(samples),max(samples)])


def save_metadata(artifacts):
    metadata_path = args.input.with_suffix('.json')
    if metadata_path.exists():
        meta = json.loads(metadata_path.read_text())
        if meta.get('threshold_flag') == 0:
            meta['threshold_rule'] = 't = floor(n/2) + 1'
        if args.baseline:
            meta['comparison_baseline'] = str(args.baseline)
        meta['aggregation'] = 'Per-run lifecycle receipt totals, followed by the median across runs.'
        meta.setdefault('scenario_isolation', 'evm_snapshot/revert; receipt gas is collected before branch reversion, so reverted-branch hashes need not remain queryable.')
        meta['usd_conversion'] = {'gas_price_gwei': 0.122, 'eth_price_usd': 1662, 'reference_date': '2026-12-01'}
        meta['artifacts_sha256'] = {str(p): hashlib.sha256(p.read_bytes()).hexdigest()
                                    for p in artifacts}
        metadata_path.write_text(json.dumps(meta, indent=2)+'\n')


def replace_table_rows(text, label, rows, selected_only=False):
    start = text.index(r'\label{' + label + '}')
    end = text.index(r'\end{table}', start)
    body = text[start:end]
    for prefix, replacement in rows:
        pattern = re.compile(r'^' + re.escape(prefix) + r' & .*$', re.MULTILINE)
        body, count = pattern.subn(lambda _: replacement, body)
        if count != 1 and not (selected_only and count == 0):
            raise ValueError(f'expected one row {prefix} in {label}')
    return text[:start] + body + text[end:]


def percent(value):
    return f'{0.0 if abs(value) < 0.005 else value:.2f}' + r'\%'


if args.baseline:
    with args.baseline.open(newline='') as stream:
        baseline = {(r['scheme'], int(r['n']), r['operation']): r for r in csv.DictReader(stream)}
    comparisons = []
    increases = {}
    for (scheme, n, t, op), gas in sorted(summary.items()):
        old = baseline[scheme, n, op]
        before = int(old['median_gas'])
        if int(old['t']) != 1:
            raise ValueError('expected a t=1 baseline')
        delta = int(gas) - before
        increase = 100 * delta / before
        comparisons.append([scheme, n, 1, t, op, before, int(gas), delta, f'{increase:.6f}'])
        increases[scheme, n, op] = (delta, increase)
    with args.comparison.open('w', newline='') as stream:
        writer = csv.writer(stream, lineterminator='\n')
        writer.writerow(['scheme', 'n', 't_baseline', 't_majority', 'operation',
                         'gas_t1', 'gas_majority', 'delta_gas', 'increase_percent'])
        writer.writerows(comparisons)
    if not args.summary_only:
        rows = []
        for n in sorted({key[1] for key in summary}):
            cells = [str(n), str(n // 2 + 1)]
            for op in ['optimistic_total', 'recovery_total']:
                cells += [percent(increases[scheme,n,op][1]) for scheme in ['sss-exact', 'sss-dual']]
            rows.append((str(n), ' & '.join(cells) + r'\\'))
        args.tex.write_text(replace_table_rows(args.tex.read_text(), 'tab:threshold_totals', rows, selected_only=True))
    save_metadata([args.input, args.summary, args.baseline, args.comparison])
    print(f'Wrote {len(comparisons)} threshold comparisons to {args.comparison}')
    raise SystemExit(0)
if args.summary_only:
    save_metadata([args.input, args.summary])
    print(f'Wrote {len(summary)} application medians to {args.summary}')
    raise SystemExit(0)
ns = sorted({key[1] for key in summary})
ts = {key[2] for key in summary}
if len(ts) != 1:
    raise ValueError('generate a separate figure file for each recovery threshold')
t = ts.pop()
def gas(scheme,n,op): return int(summary[scheme,n,t,op])
def coords(scheme,op): return ' '.join(f'({n},{gas(scheme,n,op)})' for n in ns)


text = args.tex.read_text()
for label, series in [
    ('fig:commit_open', [(scheme, 'optimistic_total') for scheme in
                         ['lsss-exact', 'sss-exact', 'lsss-dual', 'sss-dual']]),
    ('fig:complaint_recovery', [('sss-exact', op) for op in
                               ['complain', 'release_recovered', 'watcher_open']]),
]:
    end = text.index(r'\label{' + label + '}')
    start = text.rindex(r'\begin{tikzpicture}', 0, end)
    plot = text[start:end]
    values = iter(coords(scheme, op) for scheme, op in series)
    plot, count = re.subn(r'(coordinates\{)[^}]*}',
                          lambda match: match[1] + next(values) + '}', plot)
    if count != len(series):
        raise ValueError(f'unexpected plot series in {label}')
    text = text[:start] + plot + text[end:]

rows = []
for op, label in [('commit', r'\(\mathsf{commit}\)'),
                  ('lock', r'\(\mathsf{lock}\)'),
                  ('release', r'\(\mathsf{release}\)'),
                  ('complain', r'\(\mathsf{complain}\)'),
                  ('watcher_open', 'Watcher opening')]:
    cells = []
    for n in [1, 10, 19, 28]:
        value = gas('sss-exact', n, op)
        cells += [f'{value / 1e6:.2f}', rf'\${value * 0.122e-9 * 1662:.2f}']
    rows.append((label, label + ' & ' + ' & '.join(cells) + r'\\'))
args.tex.write_text(replace_table_rows(text, 'tab:contract_cost', rows))
print(f'Updated inline plot and table data in {args.tex}')
save_metadata([args.input, args.summary])
