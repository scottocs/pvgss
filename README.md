## Publicly Verifiable Generalized Secret Sharing Schemes and Their Applications

Anonymous research artifact for PVGSS and its pvTLC fair-exchange application.
It includes LSSS and recursive Shamir constructions, exact and dual-code tests,
a Mashhadi comparison, and Solidity experiments on Geth L1 and OP Stack L2.

## Pre-requisites

* Go 1.25.4: https://go.dev/dl/
* Solidity compiler 0.8.25: https://docs.soliditylang.org/en/latest/installing-solidity.html
* Node.js/npm for the pinned Solidity dependencies.
* Docker for the local Geth and OP Stack networks.
* Abigen:

  ```bash
  go install github.com/ethereum/go-ethereum/cmd/abigen@v1.14.3
  ```

## File description

* `crypto/`: PVGSS, sharing-consistency tests, Mashhadi PVSS, and pvTLC proofs.
* `crypto/bls12381/`: group arithmetic, pairings and EIP-2537 encoding.
* `main.go`: self-contained PVGSS sharing and reconstruction example.
* `compile/`: Solidity contracts and binding-generation script.
* `cmd/`: off-chain benchmarks, pvTLC gas measurements, and testnet deployment.
* `experiments/`: local Geth and OP Stack setup instructions.
* `results/`: measurements, receipts, and summaries used in the paper.
* `scripts/`: data validation, summaries, and historical OP fee queries.

## How to run

Run commands from the repository root.

1. Install dependencies:

   ```bash
   go mod download
   npm ci --prefix compile
   ```

2. Compile contracts and generate Go bindings:

   ```bash
   bash compile/compile.sh
   ```

3. Run tests, including FairSwap on Geth's in-memory Prague EVM:

   ```bash
   go test ./...
   ```

4. Run the BLS12-381 comparison for Figures 3–6:

   ```bash
   go run ./cmd/pvgssbench -compare-mashhadi -repeat 3
   python3 scripts/summarize_pvgss.py --summary-only
   ```

   All schemes use `2-of(A,B,t-of(W1,...,Wn))`, with `t=floor((n+1)/2)`.
   Results are in `results/bls12-381/pvgss/`. The sharing benchmark includes proof
   generation and matrix construction; verification reuses public-policy caches.

5. For gas measurements, start the [Geth L1 dev chain](experiments/geth/README.md).
   For L2 measurements, use the [OP Stack setup](experiments/opstack/README.md).

6. Measure L1 pvTLC gas:

   ```bash
   go run ./cmd/fairswapgas -geth -rpc http://127.0.0.1:18545 -repeat 3
   python3 scripts/summarize_fair_swap.py --summary-only
   go run ./cmd/fairswapgas -geth -rpc http://127.0.0.1:18545 -t 0 -repeat 3 \
     -out results/bls12-381/fair_swap/fair_swap_majority_gas.csv
   python3 scripts/summarize_fair_swap.py --summary-only \
     --input results/bls12-381/fair_swap/fair_swap_majority_gas.csv \
     --summary results/bls12-381/fair_swap/fair_swap_majority_summary.csv \
     --baseline results/bls12-381/fair_swap/fair_swap_summary.csv
   ```

   L1 and L2 results are separate in `results/bls12-381/fair_swap/` and `results/bls12-381/fair_swap_l2/`.
   Raw receipts accompany the CSV files. Summarizers work without the manuscript
   using `--summary-only`; local manuscript updates preserve inline plot layouts.

   Create an anonymous source archive with `python3 scripts/package_artifact.py`.

7. Run the standalone example:

   ```bash
   go run .
   ```

## Deploy the contracts to Ethereum Sepolia

Set `SEPOLIA_RPC_URL` and `TESTNET_DEPLOYER_PRIVATE_KEY` in a local `.env.testnet`
using `.env.testnet.example`, then fund the dedicated testnet account.

```bash
go run ./cmd/testnetdeploy             # read-only preflight
go run ./cmd/testnetdeploy -broadcast  # deploy FairSwap and the two test tokens
```

Deployment records are written to the ignored `deployments/` directory.

## Introduction to the application of DEX

pvTLC exchanges two agreed token amounts. Alice commits one PVGSS sharing and
locks her asset. Bob checks the terms and locks his asset. Releasing Alice's
witness `S_A` atomically exchanges both assets, giving three optimistic calls.

<div align="center">
<img src="images/dex_overview.png" alt="pvTLC direct release and watcher-assisted recovery" width="70%" />
</div>

The recovery policy is `2-of(Bob,t-of(W1,...,Wn))`, with `n+1` shareholders.
Watchers need only their registered keys and remain inactive on the optimistic
path. A public root tag binds the sharing to the release witness.

<div align="center">
<img src="images/dex_acp.png" alt="Bob and a threshold of watchers form a recovery set" width="40%" />
</div>

If Alice withholds the witness, Bob complains and combines `t` verified watcher
openings with his own share. A timely release completes the exchange; an
uncompleted session refunds its deposits after the deadline. Recovery tolerates
up to `n-t` unavailable watchers, provided the required transactions arrive in time.
