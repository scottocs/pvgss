## Publicly Verifiable Generalized Secret Sharing Schemes and Their appplications

Particularly, The newly proposed cryptographic primitive Publicly Verifiable Generalized Secret Sharing (PVGSS) is implemented using GoLang and a proof of concept implementation about a decentralized exchange (DEX) based on Ethereum is presented.

## Pre-requisites

* `Golang`  https://go.dev/dl/   

* `Solidity`  https://docs.soliditylang.org/en/v0.8.2/installing-solidity.html  Version: 0.8.20

* `Solidity compiler (solc)`  https://docs.soliditylang.org/en/latest/installing-solidity.html  
Version: 0.8.25-develop

* `Ganache-cli`  https://www.npmjs.com/package/ganache-cli
    
* `Abigen`    Version: v1.14.3
    ```bash
    go get -u github.com/ethereum/go-ethereum
    go install github.com/ethereum/go-ethereum/cmd/abigen@v1.14.3
    ```

## File description
* `crypto`  The folder includes detailed implementation of LSSS, Shamir SS, GSS (on Group G) and PVGSS. `mashhadi/` contains the [36] comparison and `fairswap/` the root-tag extension.

* `bn128`  The folder contains the source codes of curve BN128, which is compatible with EVM.
  
* `main.go`   run this file to test the functionalities of the framework.

* `test/dex_test.go` run this file to test the dex contract and get gas usage.

* `compile/contract/`  The folder stores contract source code file (.sol) and generated go contract file.

* `compile/compile.sh`  The script file compiles solidity and generates go contract file.

* `genPrvKey.sh`  The script file generates accounts and stores in the`.env` file.


## How to run

1. Generate private keys to generate the `.env` file

    ```bash
    bash genPrvKey.sh
    ```

2. start ganache

    ```bash
    ganache --accounts 20 --mnemonic "pvgss" -l 90071992547 -e 100
    ```

3. Compile the smart contract code

    ```bash
    npm install && bash compile.sh
    ```

4. Test dex gas usage

    ```bash
    cd test
    go test -v -timeout 30m -run TestDexGasSSS
    ```

5. Generate reproducible off-chain benchmark CSV 

    ```bash
    go run ./cmd/pvgssbench -out results/pvgss/bench_pvgss.csv -repeat 10
    ```

    The `-n` flag can be used to override the default watcher counts:

    ```bash
    go run ./cmd/pvgssbench -n 4,8,16 -repeat 5 -out results/pvgss/bench_pvgss.csv
    ```

    To regenerate only selected paper figures, pass `-figures`, for example:

    ```bash
    go run ./cmd/pvgssbench -figures 15 -repeat 3 -out results/pvgss/bench_pvgss_fig15.csv
    ```

    Compare PVGSS with Mashhadi [36] (Type 3) in Figures 3–6:

    ```bash
    go run ./cmd/pvgssbench -compare-ref36 -n 4,8,16,32,64,128,256,512 -repeat 3 -out results/pvgss/bench_pvgss_ref36.csv
    python3 scripts/summarize_ref36.py
    ```

    All schemes use the same Q² policy with `t=floor((n+1)/2)`.
    Public-policy preprocessing is excluded; sharing includes proof generation.

6. Generate reproducible local-chain gas CSV 

    Start a local chain first:

    ```bash
    ganache --accounts 20 --mnemonic "pvgss" -l 90071992547 -e 100
    ```

    Then run:

    ```bash
    go run ./cmd/dexgas -rpc ws://127.0.0.1:8545 -out results/dex/dex_gas.csv -schemes lsss-exact,sss-exact,lsss-dual,sss-dual
    ```

    The runner deploys fresh contracts, prepares accounts, uses `evm_increaseTime`
    for timeout transitions, and records only the target DEX operations. Its
    default watcher counts are `1,4,7,10,13,16,19,22,25,28`.

    For the root-tagged fair-swap experiment, use the same local chain:

    ```bash
    bash compile/compile.sh
    go run ./cmd/fairswapgas -rpc http://127.0.0.1:8545 -out results/fair_swap/fair_swap_gas.csv -repeat 3
    python3 scripts/summarize_fair_swap.py
    ```

    PVGSS timings are stored in `results/pvgss/` and fair-swap gas in `results/fair_swap/`.

    For `t=floor(n/2)+1`, keep the results separate from the `t=1` figures:

    ```bash
    go run ./cmd/fairswapgas -rpc http://127.0.0.1:8545 -t 0 -repeat 3 -out results/fair_swap/fair_swap_majority_gas.csv
    python3 scripts/summarize_fair_swap.py --input results/fair_swap/fair_swap_majority_gas.csv --summary results/fair_swap/fair_swap_majority_summary.csv --summary-only
    ```

7. Run the main.go
    ```bash
    go run main.go
    ```

## Deploy the contracts to Ethereum Sepolia

Sepolia is used for the public-testnet deployment. Use a dedicated testnet-only
account; do not reuse a mainnet private key.

1. Create the local configuration and fill in the RPC URL and deployer key:

    ```bash
    cp .env.testnet.example .env.testnet
    ```

2. Fund the deployer address with Sepolia ETH from a faucet.

3. Run the read-only preflight. It checks chain ID `11155111`, bytecode
   deployability, estimated gas, and the deployer balance:

    ```bash
    go run ./cmd/testnetdeploy
    ```

4. Broadcast the three deployments only after the preflight succeeds:

    ```bash
    go run ./cmd/testnetdeploy -broadcast
    ```

The command waits for and verifies the deployed bytecode, then writes contract
addresses, transaction hashes, block numbers, and gas usage to
`deployments/sepolia.json`. It never writes the private key to the deployment
record. The existing `cmd/dexgas` runner remains local-chain only because it
uses development-only RPC methods to advance time and fund accounts.

## Introduction to the application of DEX

Based on the proposed Publicly Verifiable Generalized Secret Sharing (PVGSS) scheme, we design a Decentralized Exchange (DEX) to allow exchangers to swap tokens fairly and simultaneously. In this research, we merely focus on ERC-20 token exchange. The DEX involves two roles: exchangers and watchers. Anyone can be exchangers and watchers. Each exchanger holds specific types of ERC-20 tokens, while multiple watchers collectively form a passive notary committee to address potential disputes.

Take two exchangers, i.e., Alice and Bob, and `n` watchers as an example. The DEX optimistically runs in two communication rounds for Alice and Bob, as shown by below Figure. 

<div align="center"> 
<img src="images/dex_overview.png" alt="Fair swap with direct witness release and on-demand watcher recovery" width="70%" />
</div>


In the first round, each exchanger escrows its tokens and commits to a secret using `PVGSSShare`, with all `n+2` entities as shareholders. Joint verification checks the PVGSS proof and binds a public root tag to the shared secret. The access structure is designed as `(2 of (Alice, Bob, (t of (W_1, W_2, ... , W_n))))`, as shown by below Figure.

<div align="center"> 
<img src="https://github.com/scottocs/pvgss/blob/main/images/dex_acp.png?v=2" width="40%" />
</div>


In the second round, each exchanger directly releases its root witness. The contract verifies both witnesses against their root tags and atomically exchanges the escrowed tokens.

If one exchanger releases and the other aborts, the releasing exchanger complains and `t` watchers provide verifiable shares using `PVGSSPreRecon` and `PVGSSKeyVrf`. The complainant combines these with its local share using `PVGSSRecon` and submits the recovered witness before the deadline. Missing releases at the deadline lead to refunds.
Recovery tolerates an aborting exchanger and up to `n-t` unavailable watchers, provided the recovery calls are included in time.
