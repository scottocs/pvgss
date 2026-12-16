package main

import (
	"flag"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"

	swap "pvgss/compile/contract/FairSwap"
	bls "pvgss/crypto/bls12381"
	"pvgss/crypto/fairswap"
	"pvgss/crypto/ssspvgss/gss"
)

var testRPC = flag.String("fairswap-rpc", "", "local application integration test endpoint")
var testOPRPC = flag.String("opstack-rpc", "", "local OP Stack benchmark endpoint")
var testOPOutput = flag.String("opstack-output", "", "OP Stack benchmark output directory")
var testGethRPC = flag.String("geth-rpc", "", "local Geth L1 benchmark endpoint")
var testGethOutput = flag.String("geth-output", "", "Geth L1 benchmark output directory")

func TestGethBenchmarks(t *testing.T) {
	if *testGethRPC == "" {
		t.Skip("set -geth-rpc to run the local L1 measurements")
	}
	out := *testGethOutput
	if out == "" {
		out = filepath.Join("..", "..", "results", "bls12-381", "glamsterdam", "fair_swap")
	}
	for _, c := range []struct {
		name      string
		threshold int
	}{{"fair_swap_gas", 1}, {"fair_swap_majority_gas", 0}} {
		t.Run(c.name, func(t *testing.T) {
			runOPStack(opOptions{endpoint: *testGethRPC, output: filepath.Join(out, c.name+".csv"), counts: "1,4,7,10,13,16,19,22,25,28", modes: "0,1,2,3", chainID: 1337, threshold: c.threshold, repetitions: 3, deadline: 4, checks: true, geth: true})
		})
	}
}

func TestOPStackBenchmarks(t *testing.T) {
	if *testOPRPC == "" {
		t.Skip("set -opstack-rpc to run the local L2 measurements")
	}
	out := *testOPOutput
	if out == "" {
		out = filepath.Join("..", "..", "results", "bls12-381", "glamsterdam", "fair_swap_l2")
	}
	for _, c := range []struct {
		name, counts string
		threshold    int
	}{{"opstack_gas", "1,28", 1}, {"opstack_majority_gas", "28", 0}} {
		t.Run(c.name, func(t *testing.T) {
			runOPStack(opOptions{endpoint: *testOPRPC, output: filepath.Join(out, c.name+".csv"), counts: c.counts, modes: "0,2", chainID: 2151908, threshold: c.threshold, repetitions: 3, deadline: 20, checks: true})
		})
	}
}

func TestApplicationPaths(t *testing.T) {
	endpoint := *testRPC
	if endpoint == "" {
		endpoint = os.Getenv("PVGSS_FAIRSWAP_TEST_RPC")
	}
	if endpoint == "" {
		t.Skip("set PVGSS_FAIRSWAP_TEST_RPC to a local EIP-2537 endpoint with snapshot and time-travel RPC")
	}
	r := newRunner(endpoint, 5)
	defer r.rpc.Close()
	for mode := uint8(0); mode < 4; mode++ {
		r.rejectInconsistentSharing(t, mode)
		for _, c := range [][2]int{{1, 1}, {3, 2}, {3, 3}} {
			r.runCase(c[0], c[1], mode, true)
		}
	}
}

// Every ciphertext equation and the root pairing are valid. Only the response
// consistency test can reject this malformed sharing.
func (r *runner) rejectInconsistentSharing(t *testing.T, mode uint8) {
	r.nonce++
	nonce := new(big.Int).SetUint64(r.nonce)
	header, err := r.eth.HeaderByNumber(r.ctx, nil)
	must(err)
	terms := swap.FairSwapTerms{Counterparty: r.addresses[1], Tokens: r.tokens,
		Amounts: [2]*big.Int{big.NewInt(1), big.NewInt(1)}, Watchers: r.addresses[2:5], T: big.NewInt(1),
		Deadline1: new(big.Int).SetUint64(header.Time + 3600), Deadline2: new(big.Int).SetUint64(header.Time + 7200), Mode: mode}
	ctx, err := r.contract.PreviewContext(nil, r.addresses[0], nonce, terms)
	must(err)
	root := policy(3, 1)
	secret, mask := big.NewInt(7), big.NewInt(11)
	values, err := gss.GSSShare(secret, root)
	must(err)
	masks, err := gss.GSSShare(mask, root)
	must(err)
	values[3] = new(big.Int).Mod(new(big.Int).Add(values[3], big.NewInt(1)), bls.Order)
	pk := append([]*bls.G1{r.pk[1]}, r.pk[2:5]...)
	p := &fairswap.Sharing{Tag: new(bls.G2).ScalarBaseMult(secret), TagCommit: new(bls.G2).ScalarBaseMult(mask), Responses: make([]*big.Int, 4)}
	for i := range pk {
		p.C = append(p.C, new(bls.G1).ScalarMult(pk[i], values[i]))
		p.Cp = append(p.Cp, new(bls.G1).ScalarMult(pk[i], masks[i]))
	}
	c := fairswap.Challenge(ctx, pk, p)
	response := func(a, b *big.Int) *big.Int {
		return new(big.Int).Mod(new(big.Int).Sub(a, new(big.Int).Mul(c, b)), bls.Order)
	}
	p.Shat = response(mask, secret)
	for i := range pk {
		p.Responses[i] = response(masks[i], values[i])
	}
	_, err = r.contract.Commit(r.rejectingAuth(0), nonce, terms, sharing(p))
	if err == nil || !strings.Contains(err.Error(), "inconsistent") {
		t.Fatalf("mode %d: expected GSS inconsistency rejection, got %v", mode, err)
	}
}
