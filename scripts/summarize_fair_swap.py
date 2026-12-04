#!/usr/bin/env python3
"""Compute per-run gas totals and median fair-swap plots from receipts."""
import argparse
import csv
import json
import hashlib
from collections import defaultdict
from pathlib import Path
from statistics import median

parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument('--input', type=Path, default=Path('results/fair_swap/fair_swap_gas.csv'))
parser.add_argument('--summary', type=Path, default=Path('results/fair_swap/fair_swap_summary.csv'))
parser.add_argument('--tex', type=Path, default=Path('paper/pvgss.tex'), help='manuscript to update')
parser.add_argument('--summary-only', action='store_true', help='write CSV medians without updating the manuscript')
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
values = defaultdict(list)
for (scheme, n, t, run), ops in runs.items():
    def one(path, op):
        v = ops.get((path, op), [])
        if len(v) != 1:
            raise ValueError(f'incomplete or duplicate run: {(scheme,n,t,run,path,op)}')
        return v[0]
    create = one('commitment', 'create_session')
    commits = [one('commitment', f'commit_{i}') for i in range(2)]
    releases = [one('optimistic', f'release_{i}') for i in range(2)]
    watcher = ops.get(('recovery', 'watcher_open'), [])
    if len(watcher) != t:
        raise ValueError('recovery must contain exactly t accepted watcher transactions')
    recovered = one('recovery', 'release_recovered')
    complaint = one('recovery', 'complain')
    optimistic_determine = one('optimistic', 'determine')
    recovery_determine = one('recovery', 'determine')
    metrics = dict(create_session=create, commit=commits[0], release=releases[0],
                   commit_plus_release=commits[0]+releases[0], complain=complaint,
                   watcher_open=median(watcher), watcher_open_total=sum(watcher), release_recovered=recovered,
                   recovery_completion=recovered+recovery_determine,
                   determine_optimistic=optimistic_determine, determine_recovery=recovery_determine,
                   optimistic_total=create+sum(commits)+sum(releases)+optimistic_determine,
                   recovery_total=create+sum(commits)+one('recovery','release_0')+complaint+
                                  sum(watcher)+recovered+recovery_determine)
    if ('failure', 'determine') in ops:
        metrics['determine_failure'] = one('failure', 'determine')
    for op, gas in metrics.items():
        values[scheme,n,t,op].append(gas)
summary = {key: median(v) for key,v in values.items()}
args.summary.parent.mkdir(parents=True, exist_ok=True)
with args.summary.open('w', newline='') as f:
    w = csv.writer(f)
    w.writerow(['scheme','n','t','operation','runs','median_gas','min_gas','max_gas'])
    for (scheme,n,t,op), samples in sorted(values.items()):
        w.writerow([scheme,n,t,op,len(samples),int(median(samples)),min(samples),max(samples)])
if args.summary_only:
    print(f'Wrote {len(summary)} application medians to {args.summary}')
    raise SystemExit(0)
ns = sorted({key[1] for key in summary})
ts = {key[2] for key in summary}
if len(ts) != 1:
    raise ValueError('generate a separate figure file for each recovery threshold')
t = ts.pop()
def gas(scheme,n,op): return int(summary[scheme,n,t,op])
def num(x): return f'{x:,}'.replace(',', '{,}')
def coords(scheme,op): return ' '.join(f'({n},{gas(scheme,n,op)})' for n in ns)
lines = [f'% Measured fair-swap receipt gas from {args.input.as_posix()}.']
for name,panel in [('swapCommitPlot',0),('swapRecoveryPlot',1)]:
    lines += [rf'\newcommand{{\{name}}}{{%',r'\begin{minipage}[c]{0.32\textwidth}',r'\centering',
              r'\resizebox{\linewidth}{!}{\begin{tikzpicture}',
              r'\begin{axis}[pvgssplot,xtick={1,10,19,28},xlabel=Number of watchers $n$,ylabel=Gas]']
    if panel == 0:
        for scheme,color,mark in [('lsss-exact','plotblue','*'),('sss-exact','plotorange','square*'),
                                  ('lsss-dual','plotgreen','triangle*'),('sss-dual','plotpurple','diamond*')]:
            lines.append(rf'\addplot[color={color},mark={mark}] coordinates{{{coords(scheme,"commit_plus_release")}}};')
        lines += [r'\legend{LSSS Exact, Shamir Exact, LSSS Dual, Shamir Dual}',
                  r'\end{axis}\end{tikzpicture}}',
                  r'\caption{Gas for commitment and release ($\mathsf{commit}+\mathsf{release}$).\label{fig:commit_open}}']
    else:
        for op,color,mark in [('complain','plotblue','*'),('recovery_completion','plotorange','square*'),
                              ('watcher_open','plotgreen','triangle*')]:
            lines.append(rf'\addplot[color={color},mark={mark}] coordinates{{{coords("sss-exact",op)}}};')
        lines += [r'\legend{$\mathsf{complain}$, Recovery completion, Watcher opening}',
                  r'\end{axis}\end{tikzpicture}}',
                  r'\caption{Gas for complaint and recovery operations.\label{fig:complaint_recovery}}']
    lines += [r'\end{minipage}}']
lines += [r'\newcommand{\contractcosttable}{%',r'\begin{table*}[!h]',r'\centering',
          r'\caption{Fair-swap costs. Recovery completion includes the recovered-witness release and determination.\label{tab:contract_cost}}',
          r'\setlength{\tabcolsep}{3pt}',r'\begin{tabular}{|l|r|r|r|r|r|r|r|r|}',r'\hline',
          r'Operation & \multicolumn{2}{c|}{\(n=1\)} & \multicolumn{2}{c|}{\(n=10\)} & \multicolumn{2}{c|}{\(n=19\)} & \multicolumn{2}{c|}{\(n=28\)}\\',
          r'\cline{2-9}',r' & Gas & USD & Gas & USD & Gas & USD & Gas & USD\\',r'\hline']
for op,label in [('release',r'\(\mathsf{release}\)'),
                 ('commit',r'\(\mathsf{commit}\) (Shamir exact)'),
                 ('complain',r'\(\mathsf{complain}\)'),('recovery_completion','Recovery completion'),
                 ('watcher_open','Watcher opening')]:
    if all(('sss-exact',n,t,op) in summary for n in [1,10,19,28]):
        cells=[]
        for n in [1,10,19,28]:
            v=gas('sss-exact',n,op)
            cells += [str(v),rf'\${v*0.121e-9*1933:.3f}']
        lines.append(label+' & '+' & '.join(cells)+r'\\')
lines += [r'\hline',r'\end{tabular}',r'\end{table*}}']
if 28 in ns:
    lines += [rf'\newcommand{{\swapCommitReleaseMax}}{{{num(gas("sss-exact",28,"commit_plus_release"))}}}',
              rf'\newcommand{{\swapOptimisticTotalMax}}{{{num(gas("sss-exact",28,"optimistic_total"))}}}',
              rf'\newcommand{{\swapRecoveryTotalMax}}{{{num(gas("sss-exact",28,"recovery_total"))}}}']
begin, end = '% BEGIN FAIR SWAP DATA', '% END FAIR SWAP DATA'
manuscript = args.tex.read_text()
if manuscript.count(begin) != 1 or manuscript.count(end) != 1:
    raise ValueError('expected one fair-swap data block in the manuscript')
prefix, body = manuscript.split(begin, 1)
_, suffix = body.split(end, 1)
args.tex.write_text(prefix + begin + '\n' + '\n'.join(lines) + '\n' + end + suffix)
print(f'Wrote {len(summary)} application medians to {args.summary} and {args.tex}')

metadata_path = args.input.with_suffix('.json')
if metadata_path.exists():
    meta = json.loads(metadata_path.read_text())
    meta['scenario_isolation'] = 'evm_snapshot/revert; receipt gas is collected before branch reversion, so reverted-branch hashes need not remain queryable.'
    meta['usd_conversion'] = {'gas_price_gwei': 0.121, 'eth_price_usd': 1933, 'reference_date': '2026-07-22'}
    meta['artifacts_sha256'] = {str(p): hashlib.sha256(p.read_bytes()).hexdigest()
                                for p in [args.input, args.summary]}
    metadata_path.write_text(json.dumps(meta, indent=2)+'\n')
