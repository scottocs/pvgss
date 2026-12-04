#!/usr/bin/env python3
"""Validate the common-policy comparison and generate the Figure 3--6 data."""

import argparse
import csv
from collections import defaultdict
from pathlib import Path
from statistics import median


parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument('--input', type=Path, default=Path('results/pvgss/bench_pvgss_ref36.csv'))
parser.add_argument('--summary', type=Path, default=Path('results/pvgss/bench_pvgss_ref36_summary.csv'))
parser.add_argument('--tex', type=Path, default=Path('paper/pvgss.tex'), help='manuscript to update')
parser.add_argument('--repeats', type=int, default=3)
args = parser.parse_args()

baseline = 'Mashhadi [36] (Type 3)'
series = {
    'refShareLSSS': ('12', 'LSSS-based', 'PVGSSShare'),
    'refShareShamir': ('12', 'Shamir SS-based', 'PVGSSShare'),
    'refShareMashhadi': ('12', baseline, 'Distribute'),
    'refVerifyLSSSExact': ('13', 'LSSS-based with Exact interpolation test', 'PVGSSVerify'),
    'refVerifyShamirExact': ('13', 'Shamir SS-based with Exact interpolation test', 'PVGSSVerify'),
    'refVerifyLSSSDual': ('13', 'LSSS-based with Dual code test', 'PVGSSVerify'),
    'refVerifyShamirDual': ('13', 'Shamir SS-based with Dual code test', 'PVGSSVerify'),
    'refVerifyMashhadi': ('13', baseline, 'VerifyDistribution'),
    'refKeyLSSS': ('14', 'LSSS-based', 'm*PVGSSKeyVrf'),
    'refKeyShamir': ('14', 'Shamir SS-based', 'm*PVGSSKeyVrf'),
    'refKeyMashhadi': ('14', baseline, 'm*VerifyOpening'),
    'refReconLSSS': ('15', 'LSSS-based', 'PVGSSRecon'),
    'refReconShamir': ('15', 'Shamir SS-based', 'PVGSSRecon'),
    'refReconMashhadi': ('15', baseline, 'Reconstruct'),
}
expected = set(series.values())
counts = [4, 8, 16, 32, 64, 128, 256, 512]
groups = defaultdict(dict)
with args.input.open(newline='') as stream:
    for row in csv.DictReader(stream):
        key = (row['figure'], row['scheme'], row['operation'])
        n, run = int(row['n']), int(row['run'])
        if key not in expected or n not in counts:
            raise ValueError(f'unexpected benchmark case: {key}, n={n}')
        bucket = groups[key, n]
        if run in bucket or int(row['iterations']) < 1 or int(row['ns_per_op']) <= 0:
            raise ValueError(f'invalid or duplicate measurement: {key}, n={n}, run={run}')
        ns = int(row['ns_per_op'])
        if abs(float(row['ms_per_op']) - ns / 1e6) > 1e-6:
            raise ValueError('inconsistent timing units')
        bucket[run] = ns / 1e6

medians = {}
summary = []
for key in series.values():
    for n in counts:
        measurements = groups[key, n]
        if set(measurements) != set(range(1, args.repeats + 1)):
            raise ValueError(f'incomplete repetitions: {key}, n={n}')
        values = list(measurements.values())
        value = median(values)
        medians[key, n] = value
        figure, scheme, operation = key
        summary.append([figure, scheme, n, (n + 1) // 2, n + 2, operation,
                        len(values), f'{value:.6f}', f'{min(values):.6f}', f'{max(values):.6f}'])

args.summary.parent.mkdir(parents=True, exist_ok=True)
with args.summary.open('w', newline='') as stream:
    writer = csv.writer(stream)
    writer.writerow(['figure', 'scheme', 'n', 't', 'm', 'operation', 'runs',
                     'median_ms', 'min_ms', 'max_ms'])
    writer.writerows(summary)

lines = [f'% Measured common-policy medians from {args.input.as_posix()}.']
for macro, key in series.items():
    coordinates = ' '.join(f'({n},{medians[key, n]:.6f})' for n in counts)
    lines.append('\\newcommand{\\' + macro + '}{' + coordinates + '}')
begin, end = '% BEGIN PVGSS DATA', '% END PVGSS DATA'
manuscript = args.tex.read_text()
if manuscript.count(begin) != 1 or manuscript.count(end) != 1:
    raise ValueError('expected one PVGSS data block in the manuscript')
prefix, body = manuscript.split(begin, 1)
_, suffix = body.split(end, 1)
args.tex.write_text(prefix + begin + '\n' + '\n'.join(lines) + '\n' + end + suffix)
print(f'Validated {len(summary) * args.repeats} measurements in {len(summary)} data points.')
