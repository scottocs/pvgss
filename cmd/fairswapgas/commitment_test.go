package main

import (
	"math/big"
	"testing"

	swap "pvgss/compile/contract/FairSwap"
	bls "pvgss/crypto/bls12381"
	"pvgss/crypto/fairswap"

	"github.com/ethereum/go-ethereum/common"
)

func TestPreLockArchive(t *testing.T) {
	contract, err := swap.FairSwapMetaData.GetAbi()
	if err != nil {
		t.Fatal(err)
	}
	ctx := [32]byte{42}
	nonce := big.NewInt(9)
	terms := swap.FairSwapTerms{
		Counterparty: common.Address{1}, Watchers: []common.Address{{2}, {3}, {4}},
		Tokens: [2]common.Address{{5}, {6}}, Amounts: [2]*big.Int{big.NewInt(1), big.NewInt(2)},
		T: big.NewInt(2), Deadline1: big.NewInt(50), Deadline2: big.NewInt(100),
	}
	var keys []*bls.G1
	for i := int64(1); i <= 4; i++ {
		keys = append(keys, new(bls.G1).ScalarBaseMult(big.NewInt(i)))
	}
	proof, err := fairswap.Share(big.NewInt(7), policy(3, 2), keys, ctx, false)
	if err != nil {
		t.Fatal(err)
	}
	pack := func(p swap.FairSwapSharing) []byte {
		t.Helper()
		data, err := contract.Pack("commit", nonce, terms, p)
		if err != nil {
			t.Fatal(err)
		}
		return data
	}
	p := sharing(proof)
	data := pack(p)
	root, _ := watcherTree(ctx, terms.Watchers, p.C)
	event := swap.FairSwapRecoveryData{Watchers: terms.Watchers, Ciphertexts: p.C, WatcherRoot: root}
	archive, err := verifyArchive(data, nonce, terms, ctx, keys, root, &event)
	if err != nil {
		t.Fatal(err)
	}
	if !archive.local.Equal(proof.C[0]) || group2(archive.tag) != group2(proof.Tag) || archive.paths[3].Ciphertext != p.C[3] {
		t.Fatal("incomplete recovery data")
	}

	reject := func(reason string, data []byte, agreed swap.FairSwapTerms, stored [32]byte, e *swap.FairSwapRecoveryData) {
		t.Helper()
		if _, err := verifyArchive(data, nonce, agreed, ctx, keys, stored, e); err == nil {
			t.Errorf("accepted %s", reason)
		}
	}
	reject("missing event", data, terms, root, nil)
	reject("missing calldata", nil, terms, root, &event)
	reject("truncated proof", data[:len(data)-1], terms, root, &event)
	reject("wrong stored root", data, terms, [32]byte{}, &event)
	other := terms
	other.Deadline1 = big.NewInt(51)
	reject("unagreed deadline", data, other, root, &event)
	badEvent := event
	badEvent.Watchers = []common.Address{{3}, {2}, {4}}
	reject("reordered watchers", data, terms, root, &badEvent)
	badEvent = event
	badEvent.Ciphertexts = sharing(proof).C
	badEvent.Ciphertexts[0] = point(keys[1])
	reject("different ciphertext for B", data, terms, root, &badEvent)

	// A matching event and Merkle root alone cannot validate the proof.
	bad := sharing(proof)
	bad.Cp[2] = point(keys[2])
	reject("wrong proof commitment", pack(bad), terms, root, &event)
	bad = sharing(proof)
	bad.TagCommit = group2(new(bls.G2).ScalarBaseMult(big.NewInt(1)))
	reject("wrong tag commitment", pack(bad), terms, root, &event)
	bad = sharing(proof)
	bad.Shat = bls.Order
	reject("noncanonical response", pack(bad), terms, root, &event)
}
