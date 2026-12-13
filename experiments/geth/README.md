# Geth L1 gas measurements

The supplied genesis enables Prague and its BLS12-381 precompiles at
timestamp zero. Use a fresh data volume for this Geth 1.16.9 dev chain.

```sh
docker run --rm -v "$PWD/experiments/geth:/config:ro" -v pvtlc-geth-bls:/data \
  ethereum/client-go:v1.16.9 --datadir /data init /config/genesis.json
docker run -d --name pvtlc-geth-bls -p 127.0.0.1:18545:8545 \
  -v pvtlc-geth-bls:/data ethereum/client-go:v1.16.9 \
  --datadir /data --dev --dev.period 0 --http --http.addr 0.0.0.0 \
  --http.api eth,net,web3 --http.vhosts localhost,127.0.0.1 --ipcdisable \
  --cache 256 --miner.gaslimit 60000000 --miner.gasprice 1000000 --verbosity 1
go run ./cmd/fairswapgas -geth -rpc http://127.0.0.1:18545 \
  -repeat 3 -out results/bls12-381/fair_swap/fair_swap_gas.csv
python3 scripts/summarize_fair_swap.py --summary-only
go run ./cmd/fairswapgas -geth -rpc http://127.0.0.1:18545 \
  -t 0 -repeat 3 -out results/bls12-381/fair_swap/fair_swap_majority_gas.csv
python3 scripts/summarize_fair_swap.py --summary-only \
  --input results/bls12-381/fair_swap/fair_swap_majority_gas.csv \
  --summary results/bls12-381/fair_swap/fair_swap_majority_summary.csv \
  --baseline results/bls12-381/fair_swap/fair_swap_summary.csv
```

The runner funds fresh accounts from the public Hardhat development faucet.
All four PVGSS modes share one BLS12-381 contract and use the paper's watcher counts.
Optimistic and recovery paths have independent sessions. Zero-value fixture
transactions advance dev-chain timestamps for complaints; token returns restore
initial recipient balances after settlement. These fixtures, deployment,
registration, funding, and approvals are excluded from protocol totals.

CSV files contain protocol receipts; JSON files retain raw receipts and the
genesis hash. The commands above write CSV summaries without editing the
manuscript. L1 USD costs use measured gas at the paper's stated 0.122-gwei and
USD 1,662/ETH reference prices, independently of the local mining fee.
