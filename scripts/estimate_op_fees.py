"""Reprice the paper's n=28, t=1 Shamir Exact runs at a fixed OP Mainnet block."""

import csv
import datetime as dt
import json
import time
import urllib.request
from collections import defaultdict
from functools import lru_cache
from pathlib import Path
from statistics import median


endpoint = 'https://mainnet.optimism.io'
oracle = '0x420000000000000000000000000000000000000F'
block = 160263812
priority = 1_000_000  # wei per gas
eth_usd = 1662
directory = Path('results/bls12-381/glamsterdam/fair_swap_l2')


def rpc(endpoint, method, params):
    payload = json.dumps(dict(jsonrpc='2.0', id=1, method=method, params=params)).encode()
    for attempt in range(3):
        try:
            request = urllib.request.Request(endpoint, data=payload,
                                             headers={'Content-Type': 'application/json'})
            with urllib.request.urlopen(request, timeout=20) as response:
                result = json.load(response)
            if 'error' in result:
                raise RuntimeError(result['error'])
            return result['result']
        except Exception:
            if attempt == 2:
                raise
            time.sleep(1)


@lru_cache(None)
def read_fee(selector, value=None):
    data = '0x' + selector + ('' if value is None else f'{value:064x}')
    return int(rpc(endpoint, 'eth_call', [{'to': oracle, 'data': data}, hex(block)]), 16)


def main():
    if int(rpc(endpoint, 'eth_chainId', []), 16) != 10:
        raise ValueError('expected OP Mainnet')
    header = rpc(endpoint, 'eth_getBlockByNumber', [hex(block), False])
    if header['hash'] != '0xc606323d4efd11532ece623e11eb47b6e47342cd99780ee1b2cea71f260feec9':
        raise ValueError('unexpected reference block')
    price = int(header['baseFeePerGas'], 16) + priority
    paths = defaultdict(lambda: defaultdict(list))
    with (directory / 'opstack_gas.csv').open(newline='') as stream:
        for row in csv.DictReader(stream):
            if (row['scheme'], row['n'], row['t']) != ('sss-exact', '28', '1'):
                continue
            gas, size = int(row['gas']), int(row['transaction_bytes'])
            execution = gas * price
            # GasPriceOracle.getL1FeeUpperBound(uint256) and getOperatorFee(uint256).
            data = read_fee('f1c7a58b', size)
            operator = read_fee('275aedd2', gas)
            paths[row['path']][row['run']].append(dict(
                operation=row['operation'], tx_hash=row['tx_hash'], gas=gas,
                signed_bytes=size, execution_wei=execution, l1_upper_wei=data,
                operator_wei=operator, total_upper_wei=execution + data + operator))
    medians = {}
    for path, operations in {
        'optimistic': ['commit', 'lock', 'release'],
        'recovery': ['commit', 'lock', 'complain', 'watcher_open', 'release_recovered'],
    }.items():
        runs = paths[path]
        if set(runs) != {'1', '2', '3'} or any(
                [row['operation'] for row in rows] != operations for rows in runs.values()):
            raise ValueError(f'incomplete {path} lifecycles')
        total = median(sum(r['total_upper_wei'] for r in rows) for rows in runs.values())
        medians[path] = dict(total_upper_wei=total, total_upper_usd=total * eth_usd / 10**18)
    record = dict(
        network='OP Mainnet', chain_id=10, rpc=endpoint, block=block, block_hash=header['hash'],
        queried_utc=dt.datetime.now(dt.timezone.utc).isoformat(),
        block_time_utc=dt.datetime.fromtimestamp(int(header['timestamp'], 16), dt.timezone.utc).isoformat(),
        oracle=oracle, base_fee_wei=price-priority, priority_fee_wei=priority, eth_usd=eth_usd,
        l1_base_fee_wei=read_fee('519b4bd3'), blob_base_fee_wei=read_fee('f8206140'),
        base_fee_scalar=read_fee('c5985918'), blob_base_fee_scalar=read_fee('68d5dca6'),
        method='Local gas repriced at the reference block. Use full signed transaction sizes for '
               'getL1FeeUpperBound and measured gas for getOperatorFee. Median of lifecycle sums.',
        medians=medians, runs=paths)
    (directory / 'mainnet_fee_estimate_20261201.json').write_text(json.dumps(record, indent=2) + '\n')
    print(medians)


if __name__ == '__main__':
    main()
