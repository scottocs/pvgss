#!/usr/bin/env python3
"""Summarize measured OP Stack receipts without modifying the manuscript."""

import argparse
import csv
import hashlib
import json
from collections import defaultdict
from decimal import Decimal
from pathlib import Path
from statistics import median


parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument('--input', type=Path, nargs='+', required=True)
parser.add_argument('--out', type=Path, default=Path('results/bls12-381/glamsterdam/fair_swap_l2'))
parser.add_argument('--eth-usd', type=Decimal, default=Decimal('1662'))
parser.add_argument('--l1-gwei', type=Decimal, default=Decimal('0.122'))
args = parser.parse_args()
args.out.mkdir(parents=True, exist_ok=True)

baseline = {}
baseline_files = []
baseline_hashes = set()
for file in ['fair_swap_summary.csv', 'fair_swap_majority_summary.csv']:
    path = Path('results/bls12-381/glamsterdam/fair_swap') / file
    baseline_files.append(path)
    metadata_path = path.with_name(path.name.replace('summary.csv', 'gas.json'))
    baseline_hashes.add(json.loads(metadata_path.read_text())['runtime_sha256'])
    with path.open(newline='') as stream:
        for row in csv.DictReader(stream):
            key = row['scheme'], int(row['n']), int(row['t']), row['operation']
            baseline.setdefault(key, int(row['median_gas']))

stages, runs, measurements = defaultdict(list), defaultdict(list), {}
for path in args.input:
    meta = json.loads(path.with_suffix('.json').read_text())
    if meta['network'] != 'local OP Stack':
        raise ValueError('expected actual local OP Stack receipts')
    if baseline_hashes != {meta['runtime_sha256']}:
        raise ValueError('L1 and L2 bytecode hashes must match')
    with path.open(newline='') as stream:
        for row in csv.DictReader(stream):
            gas, price, execution, l1, operator, total = (
                int(row[column]) for column in ['gas', 'effective_gas_price_wei', 'execution_fee_wei',
                                               'l1_fee_wei', 'operator_fee_wei', 'total_fee_wei'])
            if gas * price != execution or execution + l1 + operator != total:
                raise ValueError('inconsistent fee components')
            if min(gas, price, total) <= 0 or min(l1, operator) < 0:
                raise ValueError('invalid receipt fees')
            if row['tx_hash'] in measurements:
                raise ValueError('duplicate transaction')
            measurements[row['tx_hash']] = row
            config = row['scheme'], int(row['n']), int(row['t']), row['path']
            stages[config + (row['operation'],)].append((gas, execution, l1, operator, total))
            runs[config + (str(path), int(row['run']))].append(row)


def dollars(wei):
    return format(Decimal(str(wei)) * args.eth_usd / Decimal(10**18), '.15f')


with (args.out / 'stages.csv').open('w', newline='') as stream:
    writer = csv.writer(stream, lineterminator='\n')
    writer.writerow(['scheme', 'n', 't', 'path', 'operation', 'receipts', 'median_gas',
                     'execution_usd', 'l1_data_usd', 'operator_usd', 'total_usd'])
    for key, samples in sorted(stages.items()):
        values = [median(column) for column in zip(*samples)]
        writer.writerow([*key, len(samples), values[0], *map(dollars, values[1:])])

totals = defaultdict(list)
for key, rows in runs.items():
    scheme, n, t, path, _, _ = key
    operations = [row['operation'] for row in rows]
    expected = ['commit', 'lock', 'release'] if path == 'optimistic' else (
        ['commit', 'lock', 'complain', 'release_recovered'] + ['watcher_open'] * t)
    if sorted(operations) != sorted(expected):
        raise ValueError('incomplete lifecycle')
    totals[scheme, n, t, path].append([
        sum(int(row[column]) for row in rows)
        for column in ['gas', 'execution_fee_wei', 'l1_fee_wei', 'operator_fee_wei', 'total_fee_wei']
    ])

with (args.out / 'summary.csv').open('w', newline='') as stream:
    writer = csv.writer(stream, lineterminator='\n')
    writer.writerow(['scheme', 'n', 't', 'path', 'runs', 'median_gas', 'execution_usd',
                     'l1_data_usd', 'operator_usd', 'total_usd', 'min_total_usd', 'max_total_usd',
                     'baseline_l1_gas', 'baseline_l1_usd', 'usd_reduction_percent'])
    for key, samples in sorted(totals.items()):
        scheme, n, t, path = key
        values = [median(column) for column in zip(*samples)]
        old_gas = baseline[scheme, n, t, path + '_total']
        old_usd = Decimal(old_gas) * args.l1_gwei * Decimal('1e-9') * args.eth_usd
        usd = Decimal(dollars(values[-1]))
        reduction = (1 - usd / old_usd) * 100
        writer.writerow([*key, len(samples), values[0], *map(dollars, values[1:]),
                         dollars(min(s[-1] for s in samples)), dollars(max(s[-1] for s in samples)),
                         old_gas, format(old_usd, '.15f'), format(reduction, '.6f')])

metadata = {
    'inputs': [str(path) for path in args.input],
    'baseline_l1_inputs': [str(path) for path in baseline_files],
    'artifacts_sha256': {str(path): hashlib.sha256(path.read_bytes()).hexdigest()
                         for path in [*args.input, *baseline_files]},
    'transactions': len(measurements),
    'lifecycle_runs': len(runs),
    'eth_usd': str(args.eth_usd),
    'baseline_l1_gas_price_gwei': str(args.l1_gwei),
    'baseline_price_reference_date': '2026-12-01',
    'l2_fees': 'Actual local-devnet receipts and native balance decreases; no replacement gas price.',
    'comparison': 'Local OP Stack fees against the existing L1 gas measurements at the stated L1 price; not a live-mainnet fee quotation.',
    'aggregation': 'Median of per-run lifecycle sums. Stage medians are reported separately.',
}
(args.out / 'summary.json').write_text(json.dumps(metadata, indent=2) + '\n')
print(f'{len(measurements)} receipts, {len(runs)} complete lifecycle runs')
