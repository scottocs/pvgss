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
* `results/`: locally generated measurements, receipts, and summaries (Git-ignored).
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

3. Run the tests, including FairSwap with Geth's in-memory BLS12-381 precompiles:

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

5. Run the [Geth 1.17.11 Glamsterdam measurements](experiments/geth/README.md#glamsterdam-on-geth-11711)
   for both thresholds. The local chain listens on port 18546.

6. Run the [OP Stack measurements](experiments/opstack/README.md) using the same
   compiled bytecode. L1 and L2 data go to the local `fair_swap/` and
   `fair_swap_l2/` directories under `results/bls12-381/glamsterdam/`.
   Raw receipts accompany the CSV files. Use `--summary-only` with the L1 and
   off-chain summarizers to run without the local manuscript.

   Run `python3 scripts/package_artifact.py` to build the anonymous source
   archive in `output/artifact/`. The archive excludes measurements, local
   configuration, generated bindings and Git history.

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
A public root tag binds the sharing to the release witness. Watchers remain
inactive on the optimistic path.

To limit state creation under Glamsterdam, `commit` verifies the full sharing,
stores a Merkle root over watcher rows, and emits the ordered addresses and
ciphertexts in `RecoveryData`. Row 0 belongs to Bob. Each watcher leaf commits
to the session context, one-based row, address and ciphertext. An odd last
node is paired with itself.

Before locking, Bob reads the mined transaction, checks the agreed terms,
verifies the proof from calldata against the registered keys, and checks the
event against calldata and the stored root. The runner retains Bob's ciphertext
and all watcher proofs in memory until settlement. For use across restarts,
save these public data locally or retain access to the historical receipts.
A watcher can reconstruct its path from the event or obtain it from Bob.
It supplies the ciphertext and path with its decryption proof. The contract
records accepted rows in a bitmap and emits each verified share in
`WatcherOpened`. The new interface and storage layout require a fresh deployment.

<div align="center">
<img src="images/dex_acp.png" alt="Bob and a threshold of watchers form a recovery set" width="40%" />
</div>

If Alice withholds the witness, Bob complains and combines `t` verified watcher
openings with his own share. A timely release completes the exchange; an
uncompleted session refunds its deposits after the deadline. Recovery tolerates
up to `n-t` unavailable watchers, provided the required transactions arrive in time.
