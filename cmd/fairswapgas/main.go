// fairswapgas measures pvTLC receipt gas on a local chain.
package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/sha256"
	"encoding/csv"
	"encoding/json"
	"flag"
	"fmt"
	"math/big"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"time"

	swap "pvgss/compile/contract/FairSwap"
	ethToken "pvgss/compile/contract/PVETH"
	usdToken "pvgss/compile/contract/PVUSDT"
	bls "pvgss/crypto/bls12381"
	"pvgss/crypto/fairswap"
	"pvgss/crypto/lssspvgss/lsss"
	"pvgss/crypto/node"
	"pvgss/crypto/ssspvgss"

	"github.com/ethereum/go-ethereum"
	"github.com/ethereum/go-ethereum/accounts/abi/bind"
	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/core/types"
	"github.com/ethereum/go-ethereum/crypto"
	"github.com/ethereum/go-ethereum/ethclient"
	"github.com/ethereum/go-ethereum/rpc"
)

type runner struct {
	ctx       context.Context
	rpc       *rpc.Client
	eth       *ethclient.Client
	chain     *big.Int
	signing   []*ecdsa.PrivateKey
	addresses []common.Address
	sk        []*big.Int
	pk        []*bls.G1
	contract  *swap.FairSwap
	address   common.Address
	tokenA    *ethToken.PVETH
	tokenB    *usdToken.PVUSDT
	tokens    [2]common.Address
	nonce     uint64
	op        *opMeasurements
}

type row struct {
	path, operation string
	receipt         *types.Receipt
}

func main() {
	endpoint := flag.String("rpc", "http://127.0.0.1:8545", "loopback development-chain RPC")
	output := flag.String("out", "results/bls12-381/glamsterdam/fair_swap/fair_swap_gas.csv", "application-only raw CSV")
	counts := flag.String("n", "1,4,7,10,13,16,19,22,25,28", "watcher counts")
	repetitions := flag.Int("repeat", 3, "independent sessions per point")
	threshold := flag.Int("t", 1, "recovery threshold (0: majority)")
	checks := flag.Bool("checks", true, "check negative cases and token settlement")
	opstack := flag.Bool("opstack", false, "run independent sessions on a local OP Stack devnet")
	geth := flag.Bool("geth", false, "run independent sessions on a local Geth L1 dev chain")
	opChain := flag.Int64("op-chain-id", 2151908, "expected local OP Stack chain ID")
	opModes := flag.String("op-modes", "0,2", "OP Stack modes: 0=Shamir Exact, 1=LSSS Exact, 2=Shamir Dual, 3=LSSS Dual")
	opDeadline := flag.Uint64("op-deadline", 20, "seconds before the OP Stack complaint deadline")
	flag.Parse()
	if *geth {
		if *opstack {
			panic("select either Geth L1 or OP Stack L2")
		}
		runOPStack(opOptions{endpoint: *endpoint, output: *output, counts: *counts, modes: "0,1,2,3", chainID: 1337, threshold: *threshold, repetitions: *repetitions, deadline: 4, checks: *checks, geth: true})
		return
	}
	if *opstack {
		if *output == "results/bls12-381/glamsterdam/fair_swap/fair_swap_gas.csv" {
			*output = "results/bls12-381/glamsterdam/fair_swap_l2/opstack_gas.csv"
		}
		runOPStack(opOptions{endpoint: *endpoint, output: *output, counts: *counts, modes: *opModes, chainID: *opChain, threshold: *threshold, repetitions: *repetitions, deadline: *opDeadline, checks: *checks})
		return
	}
	var ns []int
	maxN := 0
	for _, v := range strings.Split(*counts, ",") {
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
	if *repetitions < 1 {
		panic("repeat must be positive")
	}
	r := newRunner(*endpoint, maxN+2)
	defer r.rpc.Close()
	must(os.MkdirAll(filepath.Dir(*output), 0o755))
	f, err := os.Create(*output)
	must(err)
	defer f.Close()
	w := csv.NewWriter(f)
	must(w.Write([]string{"scheme", "n", "t", "run", "path", "operation", "gas", "tx_hash", "session_id"}))
	w.Flush()
	names := []string{"sss-exact", "lsss-exact", "sss-dual", "lsss-dual"}
	for _, n := range ns {
		t := *threshold
		if t == 0 {
			t = n/2 + 1
		}
		if t < 1 || t > n {
			panic("invalid t")
		}
		for mode, name := range names {
			for run := 1; run <= *repetitions; run++ {
				id, rows := r.runCase(n, t, uint8(mode), *checks)
				for _, v := range rows {
					must(w.Write([]string{name, strconv.Itoa(n), strconv.Itoa(t), strconv.Itoa(run), v.path, v.operation, strconv.FormatUint(v.receipt.GasUsed, 10), v.receipt.TxHash.Hex(), id.String()}))
				}
				w.Flush()
				must(w.Error())
				fmt.Printf("%s n=%d t=%d run=%d: optimistic and recovery passed\n", name, n, t, run)
			}
		}
	}
	var client string
	must(r.rpc.CallContext(r.ctx, &client, "web3_clientVersion"))
	runtimeCode, err := r.eth.CodeAt(r.ctx, r.address, nil)
	must(err)
	digest := sha256.Sum256(runtimeCode)
	metadata := map[string]any{"protocol": "pvTLC", "pre_lock_verification": "commit calldata, registered keys, tagged PVGSS proof, RecoveryData and stored watcher root", "curve": "BLS12-381", "policy": "2-of(B,t-of(W1,...,Wn))", "leaf_order": "B,W1,...,Wn", "context_cached": true, "sharings_per_session": 1, "optimistic_transactions": 3, "leaves": "n+1", "created_utc": time.Now().UTC().Format(time.RFC3339), "rpc": *endpoint, "chain_id": r.chain.String(), "client": client, "go": runtime.Version(), "watchers": ns, "threshold_flag": *threshold, "repeats": *repetitions, "checks": *checks, "contract": r.address.Hex(), "runtime_bytes": len(runtimeCode), "runtime_sha256": fmt.Sprintf("%x", digest), "compiler": "solc 0.8.25, via-ir, optimize-runs=1, evm=paris", "notes": "Local-chain receipt gas. Watcher incentives and penalties are excluded."}
	data, err := json.MarshalIndent(metadata, "", "  ")
	must(err)
	must(os.WriteFile(strings.TrimSuffix(*output, ".csv")+".json", append(data, '\n'), 0644))
}

func newRunner(endpoint string, count int) *runner {
	u, err := url.Parse(endpoint)
	must(err)
	if u.Hostname() != "127.0.0.1" && u.Hostname() != "localhost" && u.Hostname() != "::1" {
		panic("development runner requires loopback RPC")
	}
	ctx := context.Background()
	client, err := rpc.DialContext(ctx, endpoint)
	must(err)
	r := &runner{ctx: ctx, rpc: client, eth: ethclient.NewClient(client)}
	r.chain, err = r.eth.ChainID(ctx)
	must(err)
	if r.chain.Cmp(big.NewInt(1337)) != 0 {
		panic("expected local chain ID 1337")
	}
	for i := 0; i < count; i++ {
		key, err := crypto.GenerateKey()
		must(err)
		address := crypto.PubkeyToAddress(key.PublicKey)
		var ignored any
		const balance = "0x3635C9ADC5DEA00000"
		err = client.CallContext(ctx, &ignored, "evm_setAccountBalance", address.Hex(), balance)
		if rpcErr, ok := err.(rpc.Error); ok && rpcErr.ErrorCode() == -32601 {
			err = client.CallContext(ctx, &ignored, "anvil_setBalance", address.Hex(), balance)
		}
		must(err)
		r.signing = append(r.signing, key)
		r.addresses = append(r.addresses, address)
		sk, pk := ssspvgss.PVGSSSetup()
		r.sk = append(r.sk, sk)
		r.pk = append(r.pk, pk)
	}
	r.deployApplication()
	return r
}

func (r *runner) deployApplication() {
	var tx *types.Transaction
	var err error
	r.address, tx, r.contract, err = swap.DeployFairSwap(r.auth(0), r.eth)
	must(err)
	r.wait(tx)
	r.tokens[0], tx, r.tokenA, err = ethToken.DeployPVETH(r.auth(0), r.eth)
	must(err)
	r.wait(tx)
	r.tokens[1], tx, r.tokenB, err = usdToken.DeployPVUSDT(r.auth(1), r.eth)
	must(err)
	r.wait(tx)
	var registrations []*types.Transaction
	for i := range r.signing {
		if r.op == nil {
			r.tx(r.contract.Register(r.auth(i), point(r.pk[i])))
		} else {
			tx, err := r.contract.Register(r.auth(i), point(r.pk[i]))
			must(err)
			registrations = append(registrations, tx)
		}
	}
	for _, tx := range registrations {
		r.wait(tx)
	}
	max := new(big.Int).Sub(new(big.Int).Lsh(big.NewInt(1), 256), big.NewInt(1))
	r.tx(r.tokenA.Approve(r.auth(0), r.address, max))
	r.tx(r.tokenB.Approve(r.auth(1), r.address, max))
}
func (r *runner) auth(i int) *bind.TransactOpts {
	a, err := bind.NewKeyedTransactorWithChainID(r.signing[i], r.chain)
	must(err)
	a.Context = r.ctx
	if r.op != nil {
		r.opAuth(a, r.addresses[i])
		return a
	}
	a.GasLimit = 30_000_000
	a.GasPrice = big.NewInt(2_000_000_000)
	return a
}
func (r *runner) rejectingAuth(i int) *bind.TransactOpts { a := r.auth(i); a.GasLimit = 0; return a }
func reject(tx *types.Transaction, err error) {
	if err == nil {
		panic(fmt.Sprintf("negative case accepted: %v", tx.Hash()))
	}
}
func (r *runner) tx(tx *types.Transaction, err error) *types.Receipt { must(err); return r.wait(tx) }
func (r *runner) wait(tx *types.Transaction) *types.Receipt {
	var receipt *types.Receipt
	var err error
	if r.op != nil && r.op.geth {
		// Dev-mode Geth seals on demand; avoid a one-second polling floor.
		for {
			receipt, err = r.eth.TransactionReceipt(r.ctx, tx.Hash())
			if err != ethereum.NotFound {
				break
			}
			time.Sleep(10 * time.Millisecond)
		}
	} else {
		receipt, err = bind.WaitMined(r.ctx, r.eth, tx)
	}
	must(err)
	if receipt.Status != 1 {
		_, e := r.eth.CallContract(r.ctx, callFor(tx), receipt.BlockNumber)
		panic(fmt.Sprintf("transaction reverted %s: %v", tx.Hash(), e))
	}
	if r.op != nil {
		r.measureOP(tx, receipt)
	}
	return receipt
}
func callFor(tx *types.Transaction) ethereum.CallMsg {
	signer := types.LatestSignerForChainID(tx.ChainId())
	from, err := types.Sender(signer, tx)
	must(err)
	return ethereum.CallMsg{From: from, To: tx.To(), Gas: tx.Gas(), GasPrice: tx.GasPrice(), Value: tx.Value(), Data: tx.Data()}
}
func (r *runner) advance(seconds int) {
	var ignored any
	must(r.rpc.CallContext(r.ctx, &ignored, "evm_increaseTime", seconds))
	must(r.rpc.CallContext(r.ctx, &ignored, "evm_mine"))
}
func (r *runner) balances() [2][2]*big.Int {
	var out [2][2]*big.Int
	for i := 0; i < 2; i++ {
		var err error
		out[0][i], err = r.tokenA.BalanceOf(nil, r.addresses[i])
		must(err)
		out[1][i], err = r.tokenB.BalanceOf(nil, r.addresses[i])
		must(err)
	}
	return out
}
func (r *runner) checkSettlement(before [2][2]*big.Int, amounts [2]*big.Int, success bool) {
	after := r.balances()
	for token := 0; token < 2; token++ {
		for owner := 0; owner < 2; owner++ {
			want := new(big.Int).Set(before[token][owner])
			beneficiary := token
			if success {
				beneficiary = 1 - token
			}
			if owner == beneficiary {
				want.Add(want, amounts[token])
			}
			if after[token][owner].Cmp(want) != 0 {
				panic("atomic token settlement mismatch")
			}
		}
	}
}
func (r *runner) snapshot() string {
	var id string
	must(r.rpc.CallContext(r.ctx, &id, "evm_snapshot"))
	return id
}
func (r *runner) restore(id string) {
	var ok bool
	must(r.rpc.CallContext(r.ctx, &ok, "evm_revert", id))
	if !ok {
		panic("snapshot restore failed")
	}
}
func (r *runner) advanceTo(timestamp uint64) {
	header, err := r.eth.HeaderByNumber(r.ctx, nil)
	must(err)
	if header.Time < timestamp {
		r.advance(int(timestamp - header.Time))
	}
}
func (r *runner) checkState(id *big.Int, want uint8) {
	state, _, err := r.contract.Status(nil, id)
	must(err)
	if state != want {
		panic(fmt.Sprintf("state %d, want %d", state, want))
	}
}
func (r *runner) runCase(n, t int, mode uint8, checks bool) (*big.Int, []row) {
	r.nonce++
	nonce := new(big.Int).SetUint64(r.nonce)
	id, err := r.contract.SessionId(nil, r.addresses[0], nonce)
	must(err)
	header, err := r.eth.HeaderByNumber(r.ctx, nil)
	must(err)
	amounts := [2]*big.Int{big.NewInt(10_000_000_000_000_000), new(big.Int).Mul(big.NewInt(30), big.NewInt(1_000_000_000_000_000_000))}
	terms := swap.FairSwapTerms{Counterparty: r.addresses[1], Tokens: r.tokens, Amounts: amounts,
		Watchers: r.addresses[2 : n+2], T: big.NewInt(int64(t)), Mode: mode,
		Deadline1: new(big.Int).SetUint64(header.Time + 3600), Deadline2: new(big.Int).SetUint64(header.Time + 7200)}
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
		panic("off-chain tagged proof failed")
	}
	encoded := sharing(proof)
	if checks {
		bad := encoded
		bad.Tag = group2(new(bls.G2).ScalarBaseMult(big.NewInt(123)))
		reject(r.contract.Commit(r.rejectingAuth(0), nonce, terms, bad))
		// The complete proof must be bound to the initiator and session nonce.
		reject(r.contract.Commit(r.rejectingAuth(1), nonce, terms, encoded))
		reject(r.contract.Commit(r.rejectingAuth(0), new(big.Int).Add(nonce, big.NewInt(1)), terms, encoded))
	}
	rows := []row{{"commitment", "commit", r.tx(r.contract.Commit(r.auth(0), nonce, terms, encoded))}}
	archive := r.verifyCommitment(rows[0].receipt, id, nonce, terms)
	paths := archive.paths
	ctx = archive.context
	r.checkState(id, 0)
	if checks {
		reject(r.contract.Release(r.rejectingAuth(0), id, point(witness)))
		reject(r.contract.Lock(r.rejectingAuth(0), id))
		reject(r.contract.Cancel(r.rejectingAuth(1), id))
		waiting := r.snapshot()
		before := r.balances()
		r.tx(r.contract.Cancel(r.auth(0), id))
		r.checkSettlement(before, [2]*big.Int{amounts[0], big.NewInt(0)}, false)
		r.checkState(id, 4)
		reject(r.contract.Lock(r.rejectingAuth(1), id))
		r.restore(waiting)
		waiting = r.snapshot()
		before = r.balances()
		r.advanceTo(terms.Deadline2.Uint64())
		reject(r.contract.Lock(r.rejectingAuth(1), id))
		r.tx(r.contract.Refund(r.auth(0), id))
		r.checkSettlement(before, [2]*big.Int{amounts[0], big.NewInt(0)}, false)
		r.restore(waiting)
	}
	rows = append(rows, row{"commitment", "lock", r.tx(r.contract.Lock(r.auth(1), id))})
	r.checkState(id, 1)
	before := r.balances()
	active := r.snapshot()
	if checks {
		reject(r.contract.Release(r.rejectingAuth(0), id, point(new(bls.G1).ScalarBaseMult(big.NewInt(123)))))
		reject(r.contract.Refund(r.rejectingAuth(0), id))
		reject(r.contract.Cancel(r.rejectingAuth(0), id))
		reject(r.contract.Lock(r.rejectingAuth(1), id))
		// Either party may settle with the valid witness before a complaint.
		r.tx(r.contract.Release(r.auth(1), id, point(witness)))
		r.checkSettlement(before, amounts, true)
		r.checkState(id, 3)
		r.restore(active)
		active = r.snapshot()
	}
	rows = append(rows, row{"optimistic", "release", r.tx(r.contract.Release(r.auth(0), id, point(witness)))})
	r.checkSettlement(before, amounts, true)
	r.checkState(id, 3)
	if checks {
		reject(r.contract.Release(r.rejectingAuth(0), id, point(witness)))
		reject(r.contract.Refund(r.rejectingAuth(1), id))
		reject(r.contract.Lock(r.rejectingAuth(1), id))
	}
	r.restore(active)
	if checks {
		reject(r.contract.Complain(r.rejectingAuth(1), id))
	}
	r.advanceTo(terms.Deadline1.Uint64())
	if checks {
		reject(r.contract.Complain(r.rejectingAuth(0), id))
	}
	rows = append(rows, row{"recovery", "complain", r.tx(r.contract.Complain(r.auth(1), id))})
	r.checkState(id, 2)
	recovery := r.snapshot()
	local, localProof, err := fairswap.Open(archive.local, r.sk[1], ctx, 0)
	must(err)
	if checks {
		reject(r.contract.SubmitWatcherShare(r.rejectingAuth(1), id, big.NewInt(0), point(local), point(localProof.C1), point(localProof.C2), localProof.Response, paths[0]))
		// A late direct release remains valid while watcher recovery is active.
		r.tx(r.contract.Release(r.auth(0), id, point(witness)))
		r.checkSettlement(before, amounts, true)
		r.restore(recovery)
		recovery = r.snapshot()
	}
	recoveredShares := []*bls.G1{local}
	indices := []int{0}
	for i := 0; i < t; i++ {
		index, account := i+1, i+2
		k, p, err := fairswap.Open(decodePoint(paths[index].Ciphertext), r.sk[account], ctx, index)
		must(err)
		if checks {
			wrongCtx := ctx
			wrongCtx[0] ^= 1
			_, wrong, err := fairswap.Open(decodePoint(paths[index].Ciphertext), r.sk[account], wrongCtx, index)
			must(err)
			reject(r.contract.SubmitWatcherShare(r.rejectingAuth(account), id, big.NewInt(int64(index)), point(k), point(wrong.C1), point(wrong.C2), wrong.Response, paths[index]))
		}
		rows = append(rows, row{"recovery", "watcher_open", r.tx(r.contract.SubmitWatcherShare(r.auth(account), id, big.NewInt(int64(index)), point(k), point(p.C1), point(p.C2), p.Response, paths[index]))})
		stored := r.readOpening(rows[len(rows)-1].receipt, id, big.NewInt(int64(index)))
		recoveredShares = append(recoveredShares, decodePoint(stored))
		indices = append(indices, index)
		if checks {
			reject(r.contract.SubmitWatcherShare(r.rejectingAuth(account), id, big.NewInt(int64(index)), point(k), point(p.C1), point(p.C2), p.Response, paths[index]))
		}
	}
	r.checkState(id, 2)
	if checks {
		r.checkSettlement(before, [2]*big.Int{big.NewInt(0), big.NewInt(0)}, false)
		reject(r.contract.Refund(r.rejectingAuth(1), id))
	}
	recovered, err := lsss.GrpRecon(root, recoveredShares, indices)
	must(err)
	if !recovered.Equal(witness) || !fairswap.VerifyRelease(recovered, archive.tag) {
		panic("recovered root mismatch")
	}
	rows = append(rows, row{"recovery", "release_recovered", r.tx(r.contract.Release(r.auth(1), id, point(recovered)))})
	r.checkSettlement(before, amounts, true)
	r.checkState(id, 3)
	if checks {
		r.restore(recovery)
		r.advanceTo(terms.Deadline2.Uint64())
		reject(r.contract.Release(r.rejectingAuth(1), id, point(witness)))
		rows = append(rows, row{"failure", "refund", r.tx(r.contract.Refund(r.auth(1), id))})
		r.checkSettlement(before, amounts, false)
		r.checkState(id, 4)
		reject(r.contract.Release(r.rejectingAuth(0), id, point(witness)))
		reject(r.contract.Refund(r.rejectingAuth(0), id))
	}
	return id, rows
}
func policy(n, t int) *node.Node {
	root := node.NewNode(false, 2, 2, big.NewInt(0))
	w := node.NewNode(false, n, t, big.NewInt(2))
	root.Children = []*node.Node{node.NewNode(true, 0, 1, big.NewInt(1)), w}
	for i := 0; i < n; i++ {
		w.Children = append(w.Children, node.NewNode(true, 0, 1, big.NewInt(int64(i+1))))
	}
	return root
}
func point(p *bls.G1) (words [4][32]byte) {
	data := p.Marshal()
	for i := range words {
		words[i] = [32]byte(data[32*i:])
	}
	return words
}
func group2(p *bls.G2) (words [8][32]byte) {
	data := p.Marshal()
	for i := range words {
		words[i] = [32]byte(data[32*i:])
	}
	return words
}
func sharing(p *fairswap.Sharing) swap.FairSwapSharing {
	v := swap.FairSwapSharing{Tag: group2(p.Tag), TagCommit: group2(p.TagCommit), Shat: p.Shat, Responses: p.Responses}
	for i := range p.C {
		v.C = append(v.C, point(p.C[i]))
		v.Cp = append(v.Cp, point(p.Cp[i]))
	}
	return v
}
func decodePoint(p [4][32]byte) *bls.G1 {
	v := new(bls.G1)
	must(v.Unmarshal(flattenWords(p[:])))
	return v
}
func must(err error) {
	if err != nil {
		panic(err)
	}
}
