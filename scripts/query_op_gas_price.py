#!/usr/bin/env python3
"""Read OP Mainnet fee history for one complete UTC day."""

import argparse
import datetime as dt
import json
import statistics
import time
import urllib.request
from pathlib import Path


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


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--date', required=True, help='UTC date, YYYY-MM-DD')
    parser.add_argument('--rpc', default='https://mainnet.optimism.io')
    parser.add_argument('--out', type=Path)
    args = parser.parse_args()
    if int(rpc(args.rpc, 'eth_chainId', []), 16) != 10:
        raise ValueError('expected OP Mainnet, chain ID 10')
    start_time = int(dt.datetime.combine(dt.date.fromisoformat(args.date),
                                        dt.time(), dt.timezone.utc).timestamp())
    head = rpc(args.rpc, 'eth_getBlockByNumber', ['latest', False])
    head_number, head_time = int(head['number'], 16), int(head['timestamp'], 16)
    if start_time + 86400 > head_time:
        raise ValueError('the requested UTC day is not complete')

    def block(number):
        return rpc(args.rpc, 'eth_getBlockByNumber', [hex(number), False])

    def first_at(timestamp):
        # OP Mainnet has two-second blocks; verify both date boundaries.
        number = head_number + (timestamp - head_time + 1) // 2
        current = block(number)
        while int(current['timestamp'], 16) < timestamp:
            number += 1
            current = block(number)
        previous = block(number - 1)
        while int(previous['timestamp'], 16) >= timestamp:
            number -= 1
            current, previous = previous, block(number - 1)
        return number, current

    first, first_block = first_at(start_time)
    end, end_block = first_at(start_time + 86400)
    base_fees, prices = [], []
    for start in range(first, end, 1024):
        count = min(1024, end - start)
        history = rpc(args.rpc, 'eth_feeHistory', [hex(count), hex(start + count - 1), [50]])
        if int(history['oldestBlock'], 16) != start or len(history['reward']) != count:
            raise ValueError('incomplete fee history')
        base = [int(value, 16) for value in history['baseFeePerGas'][:-1]]
        base_fees.extend(base)
        prices.extend(fee + int(tip[0], 16) for fee, tip in zip(base, history['reward']))

    def describe(values):
        return dict(min=min(values), median=statistics.median(values),
                    mean=statistics.mean(values), max=max(values))

    result = dict(rpc=args.rpc, queried_utc=dt.datetime.now(dt.timezone.utc).isoformat(),
                  target_date_utc=args.date, first_block=first, last_block=end - 1,
                  first_block_hash=first_block['hash'], next_day_first_block_hash=end_block['hash'],
                  blocks=len(base_fees), base_fee_wei=describe(base_fees),
                  block_p50_execution_gas_price_wei=describe(prices),
                  metric='Per-block baseFeePerGas + gas-use-weighted P50 priority fee, '
                         'then equal-weight aggregation across UTC-day blocks. '
                         'Not a transaction-level daily median. Excludes L1 data and operator fees.')
    output = json.dumps(result, indent=2) + '\n'
    if args.out:
        args.out.parent.mkdir(parents=True, exist_ok=True)
        args.out.write_text(output)
    print(output, end='')


if __name__ == '__main__':
    main()
