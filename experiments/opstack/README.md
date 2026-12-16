# Local OP Stack evaluation

Use the same BLS12-381 contract as on L1. The supplied L2 configuration
enables [Isthmus BLS precompiles](https://specs.optimism.io/protocol/isthmus/exec-engine.html#bls-precompiles)
at genesis. Both settlement paths run as independent sessions with funded accounts.
Generate both L1 summaries first so the comparison uses matching bytecode.

Start Docker and install [Kurtosis](https://docs.kurtosis.com/install/), then:

```sh
git clone https://github.com/ethpandaops/optimism-package.git /tmp/pvtlc-optimism-package
git -C /tmp/pvtlc-optimism-package checkout 7bef190d7c0b9f619438ed08b17bd5e5f51e72ff
kurtosis run --enclave pvtlc-l2 /tmp/pvtlc-optimism-package \
  --args-file experiments/opstack/network_params.yaml
kurtosis enclave inspect pvtlc-l2
```

Set `PVGSS_L1_RPC` and `PVGSS_L2_RPC` to the displayed execution HTTP endpoints
on localhost. Prepare the devnet, then run the benchmarks:

```sh
kurtosis files download pvtlc-l2 op-deployer-configs /tmp/pvtlc-op-deployer-configs
go run ./experiments/opstack \
  -l1 "$PVGSS_L1_RPC" -l2 "$PVGSS_L2_RPC" \
  -wallets /tmp/pvtlc-op-deployer-configs/wallets.json \
  -rollup /tmp/pvtlc-op-deployer-configs/rollup-2151908.json
go run ./cmd/fairswapgas -opstack -rpc "$PVGSS_L2_RPC" \
  -n 1,28 -t 1 -repeat 3 -out results/bls12-381/glamsterdam/fair_swap_l2/opstack_gas.csv
go run ./cmd/fairswapgas -opstack -rpc "$PVGSS_L2_RPC" \
  -n 28 -t 0 -repeat 3 -out results/bls12-381/glamsterdam/fair_swap_l2/opstack_majority_gas.csv
python3 scripts/summarize_opstack.py --input \
  results/bls12-381/glamsterdam/fair_swap_l2/opstack_gas.csv \
  results/bls12-381/glamsterdam/fair_swap_l2/opstack_majority_gas.csv
```

Modes `0,2` select Shamir Exact and Dual. Use `-op-modes 0,1,2,3` for all four
instantiations. The default expected chain ID is 2151908. The runner uses the
public, prefunded Hardhat development account; `PVGSS_OPSTACK_FUNDER_KEY` can
select another local funding account.

Receipts record execution fees and L1 data fees. Sender ETH balance differences
measure total charges independently; the remainder is the operator fee.
Deployment, registration, approvals, funding, and test-fixture balance restoration
are excluded from lifecycle totals. Exchanged tokens are returned after each
session to match the baseline's initial balances. USD conversion uses the paper's ETH price. Comparisons use
the stated L1 price and the observed local L2 fees, not live mainnet quotations.

Preparation funds the L1 batcher/proposer and accelerates the empty devnet's
initial base-fee decay. It restores the standard denominator/elasticity of 250/6
before measurements; the public setup record contains the configuration
transactions. The resulting local fee scenario is reported explicitly.
