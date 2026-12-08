# Local OP Stack results

Measured on December 8, 2026 using unchanged pvTLC bytecode. Shamir Exact and
Dual each run three times per settlement path at `(n,t) = (1,1), (28,1), (28,15)`:
36 complete lifecycles and 228 protocol transactions. All settlement, witness,
opening, and terminal-state checks pass. Every measured transaction is below
the finalized head recorded in `sync_status.json` (block 1,049; last measured block 749).

The devnet uses Geth 1.16.9 / Lighthouse 7.0.1 on L1 and OP-geth 1.101511.1 /
op-node 1.13.4 on L2, with Isthmus enabled and blob publication. Network versions,
image digests, rollup settings, and fee preparation are recorded in the JSON files.
See [reproduction instructions](../../experiments/opstack/README.md).

| Mode | n | t | Path | L2 gas | L1 USD | L2 USD |
|---|---:|---:|---|---:|---:|---:|
| Exact | 28 | 1 | Optimistic | 5,195,939 | 1.05350 | 0.00864 |
| Exact | 28 | 1 | Recovery | 5,377,444 | 1.09035 | 0.00894 |
| Dual | 28 | 1 | Optimistic | 5,510,383 | 1.11730 | 0.00916 |
| Dual | 28 | 1 | Recovery | 5,691,888 | 1.15411 | 0.00946 |
| Exact | 28 | 15 | Optimistic | 7,380,332 | 1.49646 | 0.01227 |
| Exact | 28 | 15 | Recovery | 9,630,039 | 1.95262 | 0.01601 |
| Dual | 28 | 15 | Optimistic | 5,516,715 | 1.11857 | 0.00917 |
| Dual | 28 | 15 | Recovery | 7,766,338 | 1.57472 | 0.01291 |

Values are medians of complete lifecycle sums. Gas differs from the existing
L1 measurements by at most 0.0049%; random calldata causes small differences.
The runtime bytecode SHA-256 matches both L1 datasets:
`b0b1d75d40456328c2042f1390f3a41a7b1b73be33d9a0575ac410347831be62`.

Actual L2 effective gas price is 0.001000001 gwei (1 wei base fee plus a
0.001-gwei priority fee). Receipt L1 data fees are included; operator fees are
zero. Sender ETH balance decreases independently verify total charges. L1 data
fees are below USD 0.000000000016 per lifecycle in this lightly loaded devnet.
USD uses ETH = 1,662 and the existing L1 comparison uses 0.122 gwei, both with
the paper's December 1, 2026 reference date. The resulting 99.18% reduction is
specific to these local fee parameters, not a live mainnet quote.

Deployment, funding, registration, approvals, test-fixture token returns,
watcher incentives, and bridging are excluded. Assets start on L2. Token returns
restore the initial recipient balances between sessions, matching the L1
baseline. Costs measure user-paid fees, not batcher infrastructure expenses.

`opstack*_gas.csv` contains protocol transactions and fee components. Companion
JSON files retain raw receipts, including setup and fixture transactions.
`stages.csv` reports stage medians; `summary.csv` reports lifecycle medians and
L1 comparisons. `summary.json` records aggregation and currency assumptions.
