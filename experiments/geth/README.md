# Geth L1 gas measurements

Start an isolated Geth 1.16.9 dev chain with the supplied Cancun genesis:

```sh
docker run --rm -v "$PWD/experiments/geth:/config:ro" -v pvtlc-geth-l1:/data \
  ethereum/client-go:v1.16.9 --datadir /data init /config/genesis.json
docker run -d --name pvtlc-geth-l1 -p 127.0.0.1:18545:8545 \
  -v pvtlc-geth-l1:/data ethereum/client-go:v1.16.9 \
  --datadir /data --dev --dev.period 0 --http --http.addr 0.0.0.0 \
  --http.api eth,net,web3 --http.vhosts localhost,127.0.0.1 --ipcdisable \
  --cache 256 --miner.gaslimit 60000000 --miner.gasprice 1000000 --verbosity 1
go run ./cmd/fairswapgas -geth -rpc http://127.0.0.1:18545 \
  -repeat 3 -out results/fair_swap/fair_swap_gas.csv
python3 scripts/summarize_fair_swap.py
go run ./cmd/fairswapgas -geth -rpc http://127.0.0.1:18545 \
  -t 0 -repeat 3 -out results/fair_swap/fair_swap_majority_gas.csv
python3 scripts/summarize_fair_swap.py \
  --input results/fair_swap/fair_swap_majority_gas.csv \
  --summary results/fair_swap/fair_swap_majority_summary.csv \
  --baseline results/fair_swap/fair_swap_summary.csv
```

The runner funds fresh accounts from the public Hardhat development faucet.
All four PVGSS modes use the same bytecode and watcher counts as the paper.
Optimistic and recovery paths have independent sessions. Zero-value fixture
transactions advance dev-chain timestamps for complaints; token returns restore
initial recipient balances after settlement. These fixtures, deployment,
registration, funding, and approvals are excluded from protocol totals.

CSV files contain protocol receipts; JSON files retain raw receipts and the
genesis hash. The summarizer writes inline data without changing plot/table
layouts. L1 USD costs use measured gas at the paper's stated 0.122-gwei and
USD 1,662/ETH reference prices, independently of the local mining fee.
