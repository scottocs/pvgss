#!/usr/bin/env python3
"""Validate the paper's PVGSS measurements and update inline plot coordinates."""

import argparse
import csv
import hashlib
import json
import re
from collections import defaultdict
from pathlib import Path
from statistics import median

parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument('--input', type=Path, default=Path('results/bls12-381/pvgss/bench_pvgss_comparison.csv'))
parser.add_argument('--summary', type=Path, default=Path('results/bls12-381/pvgss/bench_pvgss_comparison_summary.csv'))
parser.add_argument('--tex', type=Path, default=Path('paper/pvgss.tex'))
parser.add_argument('--summary-only', action='store_true')
parser.add_argument('--repeats', type=int, default=3)
args = parser.parse_args()

baseline = 'Mashhadi (Type 3)'
plots = {
    'fig:pvgssShare_cost': [('3', 'LSSS-based', 'PVGSSShare'),
                           ('3', 'Shamir SS-based', 'PVGSSShare'), ('3', baseline, 'Distribute')],
    'fig:pvgssVerify_cost': [('4', scheme + ' with ' + test, 'PVGSSVerify')
                            for test in ['Exact interpolation test', 'Dual code test']
                            for scheme in ['LSSS-based', 'Shamir SS-based']] +
                           [('4', baseline, 'VerifyDistribution')],
    'fig:pvgssKeyVrf_cost': [('5', 'LSSS-based', 'm*PVGSSKeyVrf'),
                            ('5', 'Shamir SS-based', 'm*PVGSSKeyVrf'), ('5', baseline, 'm*VerifyOpening')],
    'fig:pvgssRecon_cost': [('6', 'LSSS-based', 'PVGSSRecon'),
                           ('6', 'Shamir SS-based', 'PVGSSRecon'), ('6', baseline, 'Reconstruct')],
}
expected = {key for series in plots.values() for key in series}
counts = [4, 8, 16, 32, 64, 128, 256, 512]
groups = defaultdict(dict)
with args.input.open(newline='') as stream:
    for row in csv.DictReader(stream):
        key = row['figure'], row['scheme'], row['operation']
        n, run, ns = int(row['n']), int(row['run']), int(row['ns_per_op'])
        if key not in expected or n not in counts or int(row.get('t', (n + 1) // 2)) != (n + 1) // 2:
            raise ValueError(f'unexpected benchmark case: {key}, n={n}')
        bucket = groups[key, n]
        if run in bucket or int(row['iterations']) < 1 or ns <= 0:
            raise ValueError('invalid or duplicate measurement')
        if abs(float(row['ms_per_op']) - ns / 1e6) > 1e-6:
            raise ValueError('inconsistent timing units')
        bucket[run] = ns / 1e6

medians, records = {}, []
for key in sorted(expected):
    for n in counts:
        samples = groups[key, n]
        if set(samples) != set(range(1, args.repeats + 1)):
            raise ValueError(f'incomplete repetitions: {key}, n={n}')
        values = list(samples.values())
        medians[key, n] = median(values)
        figure, scheme, operation = key
        records.append([figure, scheme, n, (n + 1) // 2, n + 2, operation,
                        len(values), f'{median(values):.6f}', f'{min(values):.6f}', f'{max(values):.6f}'])
args.summary.parent.mkdir(parents=True, exist_ok=True)
with args.summary.open('w', newline='') as stream:
    writer = csv.writer(stream, lineterminator='\n')
    writer.writerow(['figure', 'scheme', 'n', 't', 'm', 'operation', 'runs', 'median_ms', 'min_ms', 'max_ms'])
    writer.writerows(records)

if not args.summary_only:
    text = args.tex.read_text()
    for label, series in plots.items():
        end = text.index(r'\label{' + label + '}')
        start = text.rindex(r'\begin{tikzpicture}', 0, end)
        coordinates = iter(' '.join(f'({n},{medians[key, n]:.6f})' for n in counts) for key in series)
        plot, count = re.subn(r'(coordinates\{)[^}]*}',
                              lambda match: match[1] + next(coordinates) + '}', text[start:end])
        if count != len(series):
            raise ValueError(f'unexpected plot series in {label}')
        text = text[:start] + plot + text[end:]
    args.tex.write_text(text)
metadata_path = args.input.with_suffix('.json')
if metadata_path.exists():
    meta = json.loads(metadata_path.read_text())
    meta['artifacts_sha256'] = {str(path): hashlib.sha256(path.read_bytes()).hexdigest()
                                for path in [args.input, args.summary]}
    metadata_path.write_text(json.dumps(meta, indent=2) + '\n')
print(f'Validated {len(records) * args.repeats} measurements in {len(records)} data points.')
