# Geth L1 results

Measured on December 8, 2026 with Geth 1.16.9, the Cancun schedule, Solidity
0.8.25, IR optimization (`runs=1`), and Paris-compatible bytecode.
All four PVGSS modes use `n = 1,4,7,10,13,16,19,22,25,28`, with `t=1` and
`t=floor(n/2)+1`, three runs per settlement path. All 480 complete lifecycles
and 2,760 protocol transactions pass validation.

With Shamir Exact and `(n,t)=(28,1)`, median optimistic and recovery totals are
5,195,687 and 5,377,420 gas. At the paper's 0.122-gwei and USD 1,662/ETH
reference prices, these cost USD 1.05350 and 1.09035. At `t=15`, recovery uses
9,630,015 gas with Exact and 7,766,290 with Dual.

The contract bytecode matches the L2 experiment. CSV files contain protocol
transactions; companion JSON files retain raw receipts and setup metadata.
Summary CSV files contain per-run totals aggregated by the median.
`fair_swap_threshold_comparison.csv` reports threshold differences.
Exchange costs exclude deployment, funding, registration, approvals, fixtures,
watcher incentives, penalties, and bridging.

See [reproduction instructions](../../experiments/geth/README.md) and the
[L2 comparison](../fair_swap_l2/README.md).
