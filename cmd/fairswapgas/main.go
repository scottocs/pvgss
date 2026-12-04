// fairswapgas measures root-tagged fair-swap receipt gas on a local chain.
package main

import (
	"bytes"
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

	bn "pvgss/bn128"
	swap "pvgss/compile/contract/FairSwap"
	ethToken "pvgss/compile/contract/PVETH"
	usdToken "pvgss/compile/contract/PVUSDT"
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
	pk        []*bn.G1
	contract  *swap.FairSwap
	address   common.Address
	tokenA    *ethToken.PVETH
	tokenB    *usdToken.PVUSDT
	tokens    [2]common.Address
}

type row struct {
	path, operation string
	receipt         *types.Receipt
}

func main() {
	endpoint := flag.String("rpc", "http://127.0.0.1:8545", "loopback development-chain RPC")
	output := flag.String("out", "results/fair_swap/fair_swap_gas.csv", "application-only raw CSV")
	counts := flag.String("n", "1,4,7,10,13,16,19,22,25,28", "watcher counts")
	repetitions := flag.Int("repeat", 3, "independent sessions per point")
	threshold := flag.Int("t", 1, "recovery threshold (0: majority)")
	checks := flag.Bool("checks", true, "check negative cases and token settlement")
	flag.Parse()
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
	metadata := map[string]any{"protocol": "root-tagged fair swap", "created_utc": time.Now().UTC().Format(time.RFC3339), "rpc": *endpoint, "chain_id": r.chain.String(), "client": client, "go": runtime.Version(), "watchers": ns, "threshold_flag": *threshold, "repeats": *repetitions, "checks": *checks, "contract": r.address.Hex(), "runtime_bytes": len(runtimeCode), "runtime_sha256": fmt.Sprintf("%x", digest), "compiler": "solc 0.8.25, via-ir, optimize-runs=1, evm=paris", "notes": "Local-chain receipt gas. Watcher incentives and penalties are excluded."}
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
		must(client.CallContext(ctx, &ignored, "evm_setAccountBalance", address.Hex(), "0x3635C9ADC5DEA00000"))
		r.signing = append(r.signing, key)
		r.addresses = append(r.addresses, address)
		sk, pk := ssspvgss.PVGSSSetup()
		r.sk = append(r.sk, sk)
		r.pk = append(r.pk, pk)
	}
	var tx *types.Transaction
	r.address, tx, r.contract, err = swap.DeployFairSwap(r.auth(0), r.eth)
	must(err)
	r.wait(tx)
	r.tokens[0], tx, r.tokenA, err = ethToken.DeployPVETH(r.auth(0), r.eth)
	must(err)
	r.wait(tx)
	r.tokens[1], tx, r.tokenB, err = usdToken.DeployPVUSDT(r.auth(1), r.eth)
	must(err)
	r.wait(tx)
	for i := range r.signing {
		r.tx(r.contract.Register(r.auth(i), point(r.pk[i])))
	}
	max := new(big.Int).Sub(new(big.Int).Lsh(big.NewInt(1), 256), big.NewInt(1))
	r.tx(r.tokenA.Approve(r.auth(0), r.address, max))
	r.tx(r.tokenB.Approve(r.auth(1), r.address, max))
	return r
}
func (r *runner) auth(i int) *bind.TransactOpts {
	a, err := bind.NewKeyedTransactorWithChainID(r.signing[i], r.chain)
	must(err)
	a.Context = r.ctx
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
	receipt, err := bind.WaitMined(r.ctx, r.eth, tx)
	must(err)
	if receipt.Status != 1 {
		_, e := r.eth.CallContract(r.ctx, callFor(tx), receipt.BlockNumber)
		panic(fmt.Sprintf("transaction reverted %s: %v", tx.Hash(), e))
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
func (r *runner) runCase(n, t int, mode uint8, checks bool) (*big.Int, []row) {
	id, err := r.contract.NextSession(nil)
	must(err)
	amounts := [2]*big.Int{big.NewInt(10_000_000_000_000_000), new(big.Int).Mul(big.NewInt(30), big.NewInt(1_000_000_000_000_000_000))}
	rows := []row{{"commitment", "create_session", r.tx(r.contract.CreateSession(r.auth(0), r.addresses[1], r.tokens, amounts, r.addresses[2:n+2], big.NewInt(int64(t)), mode))}}
	root := policy(n, t)
	pk := r.pk[:n+2]
	var ctx [2][32]byte
	var proofs [2]*fairswap.Sharing
	var witness [2]*bn.G1
	for owner := 0; owner < 2; owner++ {
		ctx[owner], err = r.contract.Context(nil, id, big.NewInt(int64(owner)))
		must(err)
		secret, err := rand.Int(rand.Reader, bn.Order)
		must(err)
		witness[owner] = new(bn.G1).ScalarBaseMult(secret)
		proofs[owner], err = fairswap.Share(secret, root, pk, ctx[owner], mode%2 == 1)
		must(err)
		if !fairswap.Verify(root, pk, proofs[owner], ctx[owner], mode >= 2) {
			panic("off-chain tagged proof failed")
		}
		encoded := sharing(proofs[owner])
		if checks {
			bad := encoded
			bad.Tag = group2(new(bn.G2).ScalarBaseMult(big.NewInt(123)))
			reject(r.contract.Commit(r.rejectingAuth(owner), id, bad))
			// An otherwise valid proof bound to the other owner must be rejected.
			wrong, err := fairswap.Share(secret, root, pk, ctx[1-owner], mode%2 == 1)
			if owner == 0 {
				other, err2 := r.contract.Context(nil, id, big.NewInt(1))
				must(err2)
				wrong, err = fairswap.Share(secret, root, pk, other, mode%2 == 1)
			}
			must(err)
			reject(r.contract.Commit(r.rejectingAuth(owner), id, sharing(wrong)))
		}
		rows = append(rows, row{"commitment", fmt.Sprintf("commit_%d", owner), r.tx(r.contract.Commit(r.auth(owner), id, encoded))})
	}
	before := r.balances()
	var snapshot string
	must(r.rpc.CallContext(r.ctx, &snapshot, "evm_snapshot"))
	if checks {
		reject(r.contract.Release(r.rejectingAuth(0), id, big.NewInt(0), point(new(bn.G1).ScalarBaseMult(big.NewInt(123)))))
	}
	for owner := 0; owner < 2; owner++ {
		rows = append(rows, row{"optimistic", fmt.Sprintf("release_%d", owner), r.tx(r.contract.Release(r.auth(owner), id, big.NewInt(int64(owner)), point(witness[owner])))})
	}
	rows = append(rows, row{"optimistic", "determine", r.tx(r.contract.Determine(r.auth(0), id))})
	r.checkSettlement(before, amounts, true)
	if checks {
		reject(r.contract.Release(r.rejectingAuth(0), id, big.NewInt(0), point(witness[0])))
		reject(r.contract.Determine(r.rejectingAuth(0), id))
	}
	var restored bool
	must(r.rpc.CallContext(r.ctx, &restored, "evm_revert", snapshot))
	if !restored {
		panic("snapshot restore failed")
	}
	rows = append(rows, row{"recovery", "release_0", r.tx(r.contract.Release(r.auth(0), id, big.NewInt(0), point(witness[0])))})
	if checks {
		reject(r.contract.Complain(r.rejectingAuth(0), id))
	}
	r.advance(3601)
	rows = append(rows, row{"recovery", "complain", r.tx(r.contract.Complain(r.auth(0), id))})
	var recoverySnapshot string
	must(r.rpc.CallContext(r.ctx, &recoverySnapshot, "evm_snapshot"))
	local, _, err := fairswap.Open(proofs[1].C[0], r.sk[0], ctx[1], 0)
	must(err)
	recoveredShares := []*bn.G1{local}
	indices := []int{0}
	for i := 0; i < t; i++ {
		index := i + 2
		k, p, err := fairswap.Open(proofs[1].C[index], r.sk[index], ctx[1], index)
		must(err)
		if checks {
			_, wrong, err := fairswap.Open(proofs[1].C[index], r.sk[index], ctx[0], index)
			must(err)
			reject(r.contract.SubmitWatcherShare(r.rejectingAuth(index), id, big.NewInt(int64(index)), point(k), point(wrong.C1), point(wrong.C2), wrong.Response))
		}
		rows = append(rows, row{"recovery", "watcher_open", r.tx(r.contract.SubmitWatcherShare(r.auth(index), id, big.NewInt(int64(index)), point(k), point(p.C1), point(p.C2), p.Response))})
		ok, stored, err := r.contract.WatcherShare(nil, id, big.NewInt(int64(index)))
		must(err)
		if !ok {
			panic("missing accepted watcher share")
		}
		decoded := decodePoint(stored)
		recoveredShares = append(recoveredShares, decoded)
		indices = append(indices, index)
		if checks {
			reject(r.contract.SubmitWatcherShare(r.rejectingAuth(index), id, big.NewInt(int64(index)), point(k), point(p.C1), point(p.C2), p.Response))
			reject(r.contract.Determine(r.rejectingAuth(0), id))
		}
	}
	recovered, err := lsss.GrpRecon(root, recoveredShares, indices)
	must(err)
	if !bytes.Equal(recovered.Marshal(), witness[1].Marshal()) || !fairswap.VerifyRelease(recovered, proofs[1].Tag) {
		panic("recovered root mismatch")
	}
	rows = append(rows, row{"recovery", "release_recovered", r.tx(r.contract.Release(r.auth(0), id, big.NewInt(1), point(recovered)))})
	rows = append(rows, row{"recovery", "determine", r.tx(r.contract.Determine(r.auth(0), id))})
	r.checkSettlement(before, amounts, true)
	if checks {
		must(r.rpc.CallContext(r.ctx, &restored, "evm_revert", recoverySnapshot))
		if !restored {
			panic("recovery snapshot restore failed")
		}
		r.advance(3601)
		reject(r.contract.Release(r.rejectingAuth(0), id, big.NewInt(1), point(witness[1])))
		rows = append(rows, row{"failure", "determine", r.tx(r.contract.Determine(r.auth(0), id))})
		r.checkSettlement(before, amounts, false)
	}
	return id, rows
}
func policy(n, t int) *node.Node {
	root := node.NewNode(false, 3, 2, big.NewInt(0))
	w := node.NewNode(false, n, t, big.NewInt(3))
	root.Children = []*node.Node{node.NewNode(true, 0, 1, big.NewInt(1)), node.NewNode(true, 0, 1, big.NewInt(2)), w}
	for i := 0; i < n; i++ {
		w.Children = append(w.Children, node.NewNode(true, 0, 1, big.NewInt(int64(i+1))))
	}
	return root
}
func point(p *bn.G1) swap.FairSwapG1Point {
	data := p.Marshal()
	return swap.FairSwapG1Point{X: new(big.Int).SetBytes(data[:32]), Y: new(big.Int).SetBytes(data[32:])}
}
func group2(p *bn.G2) swap.FairSwapG2Point {
	d := p.Marshal()
	return swap.FairSwapG2Point{X: [2]*big.Int{new(big.Int).SetBytes(d[:32]), new(big.Int).SetBytes(d[32:64])}, Y: [2]*big.Int{new(big.Int).SetBytes(d[64:96]), new(big.Int).SetBytes(d[96:])}}
}
func sharing(p *fairswap.Sharing) swap.FairSwapSharing {
	v := swap.FairSwapSharing{Tag: group2(p.Tag), TagCommit: group2(p.TagCommit), Shat: p.Shat, Responses: p.Responses}
	for i := range p.C {
		v.C = append(v.C, point(p.C[i]))
		v.Cp = append(v.Cp, point(p.Cp[i]))
	}
	return v
}
func decodePoint(p swap.FairSwapG1Point) *bn.G1 {
	data := append(p.X.FillBytes(make([]byte, 32)), p.Y.FillBytes(make([]byte, 32))...)
	v := new(bn.G1)
	_, err := v.Unmarshal(data)
	must(err)
	return v
}
func must(err error) {
	if err != nil {
		panic(err)
	}
}
