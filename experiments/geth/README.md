# Geth L1 gas measurements

## Glamsterdam on Geth 1.17.11

Run from the project root after compiling the contracts. The local chain uses
the Amsterdam execution rules from genesis and a 60 million block gas limit.
Geth's development mode simulates consensus. The system contract allocations
in `genesis-glamsterdam.json` are the code-bearing entries from
`docker run --rm ethereum/client-go:v1.17.11 --dev dumpgenesis`.

Use a separate data volume. For an existing installation, use
`docker start pvtlc-geth-glamsterdam` in place of both initialization commands.

~~~sh
docker run --rm -v "$PWD/experiments/geth:/config:ro" -v pvtlc-geth-glamsterdam:/data \
  ethereum/client-go:v1.17.11 --datadir /data init /config/genesis-glamsterdam.json
docker run -d --name pvtlc-geth-glamsterdam -p 127.0.0.1:18546:8545 \
  -v pvtlc-geth-glamsterdam:/data ethereum/client-go:v1.17.11 \
  --datadir /data --dev --dev.period 0 --http --http.addr 0.0.0.0 \
  --http.api eth,net,web3 --http.vhosts localhost,127.0.0.1 \
  --cache 256 --miner.gaslimit 60000000 --miner.gasprice 1000000 --verbosity 2
~~~

Confirm that the latest block includes `blockAccessListHash` and `slotNumber`.
These commands replace existing measurements in the specified output directory.

~~~sh
out=results/bls12-381/glamsterdam/fair_swap
rpc=http://127.0.0.1:18546
go run ./cmd/fairswapgas -geth -rpc "$rpc" -repeat 3 -out "$out/fair_swap_gas.csv"
go run ./cmd/fairswapgas -geth -rpc "$rpc" -repeat 3 -t 0 -out "$out/fair_swap_majority_gas.csv"
python3 scripts/summarize_fair_swap.py --summary-only \
  --input "$out/fair_swap_gas.csv" --summary "$out/fair_swap_summary.csv"
python3 scripts/summarize_fair_swap.py --summary-only \
  --input "$out/fair_swap_majority_gas.csv" --summary "$out/fair_swap_majority_summary.csv" \
  --baseline "$out/fair_swap_summary.csv" --comparison "$out/fair_swap_threshold_comparison.csv"
docker stop pvtlc-geth-glamsterdam
~~~

## Measurement scope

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
