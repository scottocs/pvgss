// Prepare a private devnet: fund its L1 services and settle the initial L2 base fee.
package main

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"flag"
	"fmt"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/ethereum/go-ethereum/accounts/abi"
	"github.com/ethereum/go-ethereum/accounts/abi/bind"
	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/core/types"
	"github.com/ethereum/go-ethereum/crypto"
	"github.com/ethereum/go-ethereum/ethclient"
)

func main() {
	l1RPC := flag.String("l1", "", "local L1 RPC")
	l2RPC := flag.String("l2", "", "local L2 RPC")
	wallets := flag.String("wallets", "", "local op-deployer wallets.json")
	rollup := flag.String("rollup", "", "local rollup-2151908.json")
	out := flag.String("out", "results/bls12-381/glamsterdam/fair_swap_l2/network_setup.json", "public setup record")
	flag.Parse()
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	for _, endpoint := range []string{*l1RPC, *l2RPC} {
		if !strings.HasPrefix(endpoint, "http://127.0.0.1:") {
			panic("preparation requires loopback RPC")
		}
	}
	l1, err := ethclient.DialContext(ctx, *l1RPC)
	must(err)
	defer l1.Close()
	l2, err := ethclient.DialContext(ctx, *l2RPC)
	must(err)
	defer l2.Close()
	chain, err := l1.ChainID(ctx)
	must(err)
	l2Chain, err := l2.ChainID(ctx)
	must(err)
	if chain.Int64() != 3151908 || l2Chain.Int64() != 2151908 {
		panic("unexpected chain IDs: only this private devnet is supported")
	}
	var config map[string]map[string]string
	data, err := os.ReadFile(*wallets)
	must(err)
	must(json.Unmarshal(data, &config))
	w := config["2151908"]
	var rollupConfig struct {
		SystemConfig common.Address `json:"l1_system_config_address"`
	}
	data, err = os.ReadFile(*rollup)
	must(err)
	must(json.Unmarshal(data, &rollupConfig))
	if rollupConfig.SystemConfig == (common.Address{}) {
		panic("missing SystemConfig")
	}
	key, err := crypto.HexToECDSA(strings.TrimPrefix(w["l1FaucetPrivateKey"], "0x"))
	must(err)
	faucet := crypto.PubkeyToAddress(key.PublicKey)
	var transactions []string
	for _, role := range []string{"batcher", "proposer", "systemConfigOwner"} {
		to := common.HexToAddress(w[role+"Address"])
		balance, err := l1.BalanceAt(ctx, to, nil)
		must(err)
		if balance.Cmp(new(big.Int).Mul(big.NewInt(5), big.NewInt(1e18))) >= 0 {
			continue
		}
		nonce, err := l1.PendingNonceAt(ctx, faucet)
		must(err)
		header, err := l1.HeaderByNumber(ctx, nil)
		must(err)
		tip := big.NewInt(1_000_000)
		tx := types.NewTx(&types.DynamicFeeTx{ChainID: chain, Nonce: nonce, Gas: 21000, To: &to, Value: new(big.Int).Mul(big.NewInt(20), big.NewInt(1e18)), GasTipCap: tip, GasFeeCap: new(big.Int).Add(new(big.Int).Mul(header.BaseFee, big.NewInt(2)), tip)})
		tx, err = types.SignTx(tx, types.LatestSignerForChainID(chain), key)
		must(err)
		must(l1.SendTransaction(ctx, tx))
		receipt, err := bind.WaitMined(ctx, l1, tx)
		must(err)
		if receipt.Status != 1 {
			panic("L1 service funding failed")
		}
		transactions = append(transactions, tx.Hash().Hex())
		fmt.Println("Funded L1", role)
	}
	contractABI, err := abi.JSON(strings.NewReader(`[{"type":"function","name":"setEIP1559Params","inputs":[{"type":"uint32","name":"denominator"},{"type":"uint32","name":"elasticity"}],"outputs":[]}]`))
	must(err)
	contract := bind.NewBoundContract(rollupConfig.SystemConfig, contractABI, l1, l1, l1)
	owner, err := crypto.HexToECDSA(strings.TrimPrefix(w["systemConfigOwnerPrivateKey"], "0x"))
	must(err)
	setParams := func(denominator uint32) {
		a, err := bind.NewKeyedTransactorWithChainID(owner, chain)
		must(err)
		a.Context = ctx
		header, err := l1.HeaderByNumber(ctx, nil)
		must(err)
		a.GasTipCap = big.NewInt(1_000_000)
		a.GasFeeCap = new(big.Int).Add(new(big.Int).Mul(header.BaseFee, big.NewInt(2)), a.GasTipCap)
		tx, err := contract.Transact(a, "setEIP1559Params", denominator, uint32(6))
		must(err)
		receipt, err := bind.WaitMined(ctx, l1, tx)
		must(err)
		if receipt.Status != 1 {
			panic("fee parameter update failed")
		}
		transactions = append(transactions, tx.Hash().Hex())
	}
	initial, err := l2.HeaderByNumber(ctx, nil)
	must(err)
	// An empty devnet starts at 1 gwei and decays slowly. Accelerate only this
	// bootstrap decay, then restore the standard 250/6 parameters before testing.
	setParams(1)
	for {
		header, err := l2.HeaderByNumber(ctx, nil)
		must(err)
		if header.BaseFee.Cmp(big.NewInt(100)) <= 0 {
			break
		}
		time.Sleep(time.Second)
	}
	setParams(250)
	var final *types.Header
	for {
		final, err = l2.HeaderByNumber(ctx, nil)
		must(err)
		extra := final.Extra
		if len(extra) >= 9 && binary.BigEndian.Uint32(extra[1:5]) == 250 && binary.BigEndian.Uint32(extra[5:9]) == 6 {
			break
		}
		time.Sleep(time.Second)
	}
	record := map[string]any{"created_utc": time.Now().UTC().Format(time.RFC3339), "l1_chain_id": chain.String(), "l2_chain_id": l2Chain.String(), "system_config": rollupConfig.SystemConfig.Hex(), "initial_l2_base_fee_wei": initial.BaseFee.String(), "final_l2_base_fee_wei": final.BaseFee.String(), "final_l2_block": final.Number.Uint64(), "eip1559_denominator": 250, "eip1559_elasticity": 6, "bootstrap_transactions": transactions, "note": "L1 services funded from the devnet faucet. Initial empty-network base fee decayed with temporary denominator=1; restored to 250/6 before measurements. pvTLC bytecode unchanged."}
	data, err = json.MarshalIndent(record, "", "  ")
	must(err)
	must(os.MkdirAll(filepath.Dir(*out), 0755))
	must(os.WriteFile(*out, append(data, '\n'), 0644))
	fmt.Println("Devnet prepared; L2 base fee wei:", final.BaseFee)
}

func must(err error) {
	if err != nil {
		panic(err)
	}
}
