package main

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/csv"
	"encoding/json"
	"fmt"
	"math/big"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	swap "pvgss/compile/contract/FairSwap"
	bls "pvgss/crypto/bls12381"
	"pvgss/crypto/fairswap"
	"pvgss/crypto/lssspvgss/lsss"
	"pvgss/crypto/ssspvgss"

	"github.com/ethereum/go-ethereum"
	"github.com/ethereum/go-ethereum/accounts/abi/bind"
	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/common/hexutil"
	"github.com/ethereum/go-ethereum/core/types"
	"github.com/ethereum/go-ethereum/crypto"
	"github.com/ethereum/go-ethereum/ethclient"
	"github.com/ethereum/go-ethereum/rpc"
)

type opOptions struct {
	endpoint, output, counts, modes string
	chainID                         int64
	threshold, repetitions          int
	deadline                        uint64
	checks                          bool
	geth                            bool
}

type opFee struct {
	Gas              uint64          `json:"gas_used"`
	Price            string          `json:"effective_gas_price_wei"`
	Execution        string          `json:"execution_fee_wei"`
	L1               string          `json:"l1_fee_wei"`
	Operator         string          `json:"operator_fee_wei"`
	Total            string          `json:"total_fee_wei"`
	TransactionBytes int             `json:"transaction_bytes"`
	CalldataBytes    int             `json:"calldata_bytes"`
	Block            uint64          `json:"block"`
	Raw              json.RawMessage `json:"receipt"`
}

type opMeasurements struct {
	before map[common.Address]*big.Int
	fees   map[common.Hash]opFee
	geth   bool
}

func (r *runner) opAuth(a *bind.TransactOpts, address common.Address) {
	header, err := r.eth.HeaderByNumber(r.ctx, nil)
	must(err)
	tip, err := r.eth.SuggestGasTipCap(r.ctx)
	must(err)
	a.GasTipCap = tip
	a.GasFeeCap = new(big.Int).Add(new(big.Int).Mul(header.BaseFee, big.NewInt(2)), tip)
	// Let eth_estimateGas determine the limit; retain the actual receipt usage.
	a.GasLimit = 0
	balance, err := r.eth.BalanceAt(r.ctx, address, nil)
	must(err)
	r.op.before[address] = balance
}

func (r *runner) measureOP(tx *types.Transaction, receipt *types.Receipt) {
	var raw json.RawMessage
	must(r.rpc.CallContext(r.ctx, &raw, "eth_getTransactionReceipt", tx.Hash()))
	var extension struct {
		L1Fee *hexutil.Big `json:"l1Fee"`
	}
	must(json.Unmarshal(raw, &extension))
	if r.op.geth {
		if extension.L1Fee != nil {
			panic("expected Geth L1 receipts, received OP Stack data fee")
		}
		extension.L1Fee = (*hexutil.Big)(new(big.Int))
	} else if extension.L1Fee == nil {
		panic("missing OP Stack l1Fee: refusing to report execution-only fees as total cost")
	}
	from, err := types.Sender(types.LatestSignerForChainID(r.chain), tx)
	must(err)
	before := r.op.before[from]
	if before == nil {
		panic("missing sender balance before transaction")
	}
	after, err := r.eth.BalanceAt(r.ctx, from, receipt.BlockNumber)
	must(err)
	// Contract calls exchange ERC20s, never native ETH. The sender's native
	// balance decrease therefore independently measures all transaction fees.
	total := new(big.Int).Sub(new(big.Int).Sub(before, after), tx.Value())
	execution := new(big.Int).Mul(new(big.Int).SetUint64(receipt.GasUsed), receipt.EffectiveGasPrice)
	l1 := (*big.Int)(extension.L1Fee)
	operator := new(big.Int).Sub(new(big.Int).Sub(total, execution), l1)
	if operator.Sign() < 0 {
		panic("OP fee components exceed the sender's measured balance decrease")
	}
	if r.op.geth && operator.Sign() != 0 {
		panic("Geth L1 balance decrease differs from the execution fee")
	}
	encoded, err := tx.MarshalBinary()
	must(err)
	r.op.fees[tx.Hash()] = opFee{receipt.GasUsed, receipt.EffectiveGasPrice.String(), execution.String(), l1.String(), operator.String(), total.String(), len(encoded), len(tx.Data()), receipt.BlockNumber.Uint64(), raw}
}

func newOPRunner(o opOptions, count int) *runner {
	u, err := url.Parse(o.endpoint)
	must(err)
	if u.Hostname() != "127.0.0.1" && u.Hostname() != "localhost" && u.Hostname() != "::1" {
		panic("OP benchmark requires loopback RPC")
	}
	if o.chainID == 1 || o.chainID == 10 || o.chainID == 8453 || o.chainID == 42161 {
		panic("OP benchmark requires a private development chain")
	}
	client, err := rpc.DialContext(context.Background(), o.endpoint)
	must(err)
	r := &runner{ctx: context.Background(), rpc: client, eth: ethclient.NewClient(client), op: &opMeasurements{before: make(map[common.Address]*big.Int), fees: make(map[common.Hash]opFee), geth: o.geth}}
	r.chain, err = r.eth.ChainID(r.ctx)
	must(err)
	if r.chain.Cmp(big.NewInt(o.chainID)) != 0 {
		panic("unexpected OP Stack chain ID")
	}
	if o.geth {
		var client string
		must(r.rpc.CallContext(r.ctx, &client, "web3_clientVersion"))
		if !strings.HasPrefix(client, "Geth/") || r.chain.Int64() != 1337 {
			panic("Geth L1 benchmarks require the private Geth chain 1337")
		}
	}
	// Public Hardhat development key, prefunded by fund_dev_accounts.
	funderKey := os.Getenv("PVGSS_OPSTACK_FUNDER_KEY")
	if funderKey == "" {
		funderKey = "ac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80"
	}
	funder, err := crypto.HexToECDSA(strings.TrimPrefix(funderKey, "0x"))
	must(err)
	funderAddress := crypto.PubkeyToAddress(funder.PublicKey)
	nonce, err := r.eth.PendingNonceAt(r.ctx, funderAddress)
	must(err)
	header, err := r.eth.HeaderByNumber(r.ctx, nil)
	must(err)
	tip, err := r.eth.SuggestGasTipCap(r.ctx)
	must(err)
	feeCap := new(big.Int).Add(new(big.Int).Mul(header.BaseFee, big.NewInt(4)), tip)
	var funding []*types.Transaction
	for i := 0; i < count; i++ {
		key, err := crypto.GenerateKey()
		must(err)
		address := crypto.PubkeyToAddress(key.PublicKey)
		// Amsterdam charges state gas for funding a previously empty account.
		value := new(big.Int).Exp(big.NewInt(10), big.NewInt(19), nil)
		gas, err := r.eth.EstimateGas(r.ctx, ethereum.CallMsg{From: funderAddress, To: &address, Value: value})
		must(err)
		tx := types.NewTx(&types.DynamicFeeTx{ChainID: r.chain, Nonce: nonce + uint64(i), GasTipCap: tip, GasFeeCap: feeCap, Gas: gas, To: &address, Value: value})
		tx, err = types.SignTx(tx, types.LatestSignerForChainID(r.chain), funder)
		must(err)
		must(r.eth.SendTransaction(r.ctx, tx))
		funding = append(funding, tx)
		r.signing = append(r.signing, key)
		r.addresses = append(r.addresses, address)
		sk, pk := ssspvgss.PVGSSSetup()
		r.sk = append(r.sk, sk)
		r.pk = append(r.pk, pk)
	}
	for _, tx := range funding {
		receipt, err := bind.WaitMined(r.ctx, r.eth, tx)
		must(err)
		if receipt.Status != 1 {
			panic("development-account funding failed")
		}
	}
	r.deployApplication()
	return r
}

func runOPStack(o opOptions) {
	if o.repetitions < 1 || (o.geth && o.deadline < 4) || (!o.geth && o.deadline < 10) {
		panic("positive repetitions and an OP complaint deadline of at least 10 seconds are required")
	}
	var ns, modes []int
	maxN := 0
	for _, v := range strings.Split(o.counts, ",") {
		n, err := strconv.Atoi(strings.TrimSpace(v))
		must(err)
		if n < 1 {
			panic("n must be positive")
		}
		ns = append(ns, n)
		if n > maxN {
			maxN = n
		}
	}
	for _, v := range strings.Split(o.modes, ",") {
		mode, err := strconv.Atoi(strings.TrimSpace(v))
		must(err)
		if mode < 0 || mode > 3 {
			panic("invalid OP verification mode")
		}
		modes = append(modes, mode)
	}
	r := newOPRunner(o, maxN+2)
	defer r.rpc.Close()
	must(os.MkdirAll(filepath.Dir(o.output), 0o755))
	f, err := os.Create(o.output)
	must(err)
	defer f.Close()
	w := csv.NewWriter(f)
	must(w.Write([]string{"scheme", "n", "t", "run", "path", "operation", "gas", "effective_gas_price_wei", "execution_fee_wei", "l1_fee_wei", "operator_fee_wei", "total_fee_wei", "calldata_bytes", "transaction_bytes", "block", "tx_hash", "session_id"}))
	names := []string{"sss-exact", "lsss-exact", "sss-dual", "lsss-dual"}
	for _, n := range ns {
		t := o.threshold
		if t == 0 {
			t = n/2 + 1
		}
		if t < 1 || t > n {
			panic("invalid threshold")
		}
		for _, mode := range modes {
			for run := 1; run <= o.repetitions; run++ {
				for _, recovery := range []bool{false, true} {
					id, rows := r.runOPCase(n, t, uint8(mode), recovery, o.deadline, o.checks)
					path := "optimistic"
					if recovery {
						path = "recovery"
					}
					for _, v := range rows {
						fee := r.op.fees[v.receipt.TxHash]
						must(w.Write([]string{names[mode], strconv.Itoa(n), strconv.Itoa(t), strconv.Itoa(run), path, v.operation, strconv.FormatUint(fee.Gas, 10), fee.Price, fee.Execution, fee.L1, fee.Operator, fee.Total, strconv.Itoa(fee.CalldataBytes), strconv.Itoa(fee.TransactionBytes), strconv.FormatUint(fee.Block, 10), v.receipt.TxHash.Hex(), id.String()}))
					}
					w.Flush()
					must(w.Error())
					fmt.Printf("%s n=%d t=%d run=%d %s: settlement passed\n", names[mode], n, t, run, path)
				}
			}
		}
	}
	var client string
	must(r.rpc.CallContext(r.ctx, &client, "web3_clientVersion"))
	code, err := r.eth.CodeAt(r.ctx, r.address, nil)
	must(err)
	digest := sha256.Sum256(code)
	meta := map[string]any{"protocol": "pvTLC", "pre_lock_verification": "commit calldata, registered keys, tagged PVGSS proof, RecoveryData and stored watcher root", "curve": "BLS12-381", "network": "local OP Stack", "chain_id": r.chain.String(), "client": client, "rpc": o.endpoint, "created_utc": time.Now().UTC().Format(time.RFC3339), "policy": "2-of(B,t-of(W1,...,Wn))", "watchers": ns, "threshold_flag": o.threshold, "modes": modes, "repeats": o.repetitions, "checks": o.checks, "complaint_deadline_seconds": o.deadline, "runtime_sha256": fmt.Sprintf("%x", digest), "contract": r.address.Hex(), "session_isolation": "independent sessions, common deployment; exchanged tokens returned after each completed session to reproduce the original zero recipient balances; no snapshot or time-travel RPC", "fee_accounting": "native sender balance decrease, cross-checked against receipt execution fee and l1Fee; remainder is operator fee", "notes": "Actual local-devnet fees; not mainnet quotations. Deployment, key registration, approvals, balance restoration, and watcher incentives are excluded from lifecycle totals.", "receipts": r.op.fees}
	if o.geth {
		meta["network"] = "local Geth L1"
		meta["compiler"] = "solc 0.8.25, via-ir, optimize-runs=1, evm=paris"
		meta["fee_accounting"] = "receipt gasUsed times effectiveGasPrice, independently checked against native sender balance decrease"
		meta["scenario_isolation"] = meta["session_isolation"]
		meta["block_production"] = "Geth --dev.period=0; excluded zero-value self-transfers advance block timestamps for complaints"
		// The Go client's older Header type omits Amsterdam fields when hashing.
		var genesis struct{ Hash common.Hash }
		must(r.rpc.CallContext(r.ctx, &genesis, "eth_getBlockByNumber", "0x0", false))
		if genesis.Hash == (common.Hash{}) {
			panic("missing Geth genesis hash")
		}
		meta["genesis_hash"] = genesis.Hash.Hex()
	}
	data, err := json.MarshalIndent(meta, "", "  ")
	must(err)
	must(os.WriteFile(strings.TrimSuffix(o.output, ".csv")+".json", append(data, '\n'), 0644))
}

func (r *runner) runOPCase(n, t int, mode uint8, recovery bool, deadline uint64, checks bool) (*big.Int, []row) {
	r.nonce++
	nonce := new(big.Int).SetUint64(r.nonce)
	id, err := r.contract.SessionId(nil, r.addresses[0], nonce)
	must(err)
	header, err := r.eth.HeaderByNumber(r.ctx, nil)
	must(err)
	amounts := [2]*big.Int{big.NewInt(10_000_000_000_000_000), new(big.Int).Mul(big.NewInt(30), big.NewInt(1_000_000_000_000_000_000))}
	terms := swap.FairSwapTerms{Counterparty: r.addresses[1], Tokens: r.tokens, Amounts: amounts, Watchers: r.addresses[2 : n+2], T: big.NewInt(int64(t)), Mode: mode, Deadline1: new(big.Int).SetUint64(header.Time + deadline), Deadline2: new(big.Int).SetUint64(header.Time + deadline + 120 + uint64(t)*4)}
	ctx, err := r.contract.PreviewContext(nil, r.addresses[0], nonce, terms)
	must(err)
	root := policy(n, t)
	pk := append([]*bls.G1{r.pk[1]}, r.pk[2:n+2]...)
	secret, err := rand.Int(rand.Reader, bls.Order)
	must(err)
	witness := new(bls.G1).ScalarBaseMult(secret)
	proof, err := fairswap.Share(secret, root, pk, ctx, mode%2 == 1)
	must(err)
	if !fairswap.Verify(root, pk, proof, ctx, mode >= 2) {
		panic("off-chain sharing verification failed")
	}
	encoded := sharing(proof)
	if checks {
		bad := encoded
		bad.Tag = group2(new(bls.G2).ScalarBaseMult(big.NewInt(123)))
		reject(r.contract.Commit(r.rejectingAuth(0), nonce, terms, bad))
		reject(r.contract.Commit(r.rejectingAuth(1), nonce, terms, encoded))
	}
	rows := []row{{"", "commit", r.tx(r.contract.Commit(r.auth(0), nonce, terms, encoded))}}
	archive := r.verifyCommitment(rows[0].receipt, id, nonce, terms)
	paths := archive.paths
	ctx = archive.context
	r.checkState(id, 0)
	rows = append(rows, row{"", "lock", r.tx(r.contract.Lock(r.auth(1), id))})
	r.checkState(id, 1)
	before := r.balances()
	if checks {
		reject(r.contract.Release(r.rejectingAuth(0), id, point(new(bls.G1).ScalarBaseMult(big.NewInt(123)))))
		reject(r.contract.Refund(r.rejectingAuth(1), id))
	}
	if !recovery {
		rows = append(rows, row{"", "release", r.tx(r.contract.Release(r.auth(0), id, point(witness)))})
	} else {
		for {
			header, err := r.eth.HeaderByNumber(r.ctx, nil)
			must(err)
			if header.Time >= terms.Deadline1.Uint64() {
				break
			}
			if r.op.geth {
				r.mineGethBlock()
			} else {
				time.Sleep(500 * time.Millisecond)
			}
		}
		rows = append(rows, row{"", "complain", r.tx(r.contract.Complain(r.auth(1), id))})
		r.checkState(id, 2)
		local, _, err := fairswap.Open(archive.local, r.sk[1], ctx, 0)
		must(err)
		shares, indices := []*bls.G1{local}, []int{0}
		var openings []*types.Transaction
		for i := 0; i < t; i++ {
			index, account := i+1, i+2
			k, p, err := fairswap.Open(decodePoint(paths[index].Ciphertext), r.sk[account], ctx, index)
			must(err)
			if checks {
				wrong := ctx
				wrong[0] ^= 1
				_, bad, err := fairswap.Open(decodePoint(paths[index].Ciphertext), r.sk[account], wrong, index)
				must(err)
				reject(r.contract.SubmitWatcherShare(r.rejectingAuth(account), id, big.NewInt(int64(index)), point(k), point(bad.C1), point(bad.C2), bad.Response, paths[index]))
			}
			tx, err := r.contract.SubmitWatcherShare(r.auth(account), id, big.NewInt(int64(index)), point(k), point(p.C1), point(p.C2), p.Response, paths[index])
			must(err)
			openings = append(openings, tx)
			shares = append(shares, k)
			indices = append(indices, index)
		}
		// Watchers submit independent transactions; each still has its own receipt.
		for i, tx := range openings {
			index, account := i+1, i+2
			rows = append(rows, row{"", "watcher_open", r.wait(tx)})
			stored := r.readOpening(rows[len(rows)-1].receipt, id, big.NewInt(int64(index)))
			if !decodePoint(stored).Equal(shares[index]) {
				panic("wrong watcher event")
			}
			shares[index] = decodePoint(stored)
			if checks {
				k, p, err := fairswap.Open(decodePoint(paths[index].Ciphertext), r.sk[account], ctx, index)
				must(err)
				reject(r.contract.SubmitWatcherShare(r.rejectingAuth(account), id, big.NewInt(int64(index)), point(k), point(p.C1), point(p.C2), p.Response, paths[index]))
			}
		}
		recovered, err := lsss.GrpRecon(root, shares, indices)
		must(err)
		if !recovered.Equal(witness) || !fairswap.VerifyRelease(recovered, archive.tag) {
			panic("recovered witness mismatch")
		}
		rows = append(rows, row{"", "release_recovered", r.tx(r.contract.Release(r.auth(1), id, point(recovered)))})
	}
	r.checkState(id, 3)
	r.checkSettlement(before, amounts, true)
	if checks {
		reject(r.contract.Release(r.rejectingAuth(0), id, point(witness)))
		reject(r.contract.Refund(r.rejectingAuth(1), id))
	}
	// Restore zero recipient balances between independent sessions. These
	// test-fixture transfers are outside lifecycle totals.
	r.tx(r.tokenA.Transfer(r.auth(1), r.addresses[0], amounts[0]))
	r.tx(r.tokenB.Transfer(r.auth(0), r.addresses[1], amounts[1]))
	return id, rows
}

func (r *runner) mineGethBlock() {
	a := r.auth(0)
	nonce, err := r.eth.PendingNonceAt(r.ctx, r.addresses[0])
	must(err)
	tx := types.NewTx(&types.DynamicFeeTx{ChainID: r.chain, Nonce: nonce, GasTipCap: a.GasTipCap, GasFeeCap: a.GasFeeCap, Gas: 21000, To: &r.addresses[0], Value: new(big.Int)})
	tx, err = a.Signer(r.addresses[0], tx)
	must(err)
	must(r.eth.SendTransaction(r.ctx, tx))
	r.wait(tx)
}
