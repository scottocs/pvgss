package main

import (
	"bytes"
	"errors"
	"math/big"
	"slices"

	swap "pvgss/compile/contract/FairSwap"
	bls "pvgss/crypto/bls12381"
	"pvgss/crypto/fairswap"

	"github.com/ethereum/go-ethereum/accounts/abi"
	"github.com/ethereum/go-ethereum/accounts/abi/bind"
	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/core/types"
	"github.com/ethereum/go-ethereum/crypto"
)

// Keep B's row and the watcher rows with their paths until settlement. The
// recovery phase needs neither the dealer's proof object nor another log query.
type recoveryArchive struct {
	context [32]byte
	local   *bls.G1
	tag     *bls.G2
	paths   []swap.FairSwapRowProof
}

// Verify a direct, mined call before B locks any funds. The only local inputs
// are the agreed session parameters. Read immutable keys and the root at commit.
func (r *runner) verifyCommitment(receipt *types.Receipt, id, nonce *big.Int, terms swap.FairSwapTerms) recoveryArchive {
	tx, pending, err := r.eth.TransactionByHash(r.ctx, receipt.TxHash)
	must(err)
	if pending || receipt.Status != types.ReceiptStatusSuccessful || tx.Hash() != receipt.TxHash ||
		tx.To() == nil || *tx.To() != r.address || tx.ChainId().Cmp(r.chain) != 0 {
		panic("unexpected commit transaction")
	}
	from, err := types.Sender(types.LatestSignerForChainID(r.chain), tx)
	must(err)
	if from != r.addresses[0] || terms.Counterparty != r.addresses[1] ||
		crypto.Keccak256Hash(common.LeftPadBytes(from.Bytes(), 32), common.LeftPadBytes(nonce.Bytes(), 32)).Big().Cmp(id) != 0 {
		panic("unexpected commit session")
	}
	opts := &bind.CallOpts{Context: r.ctx, BlockNumber: receipt.BlockNumber}
	ctx, err := r.contract.Context(opts, id)
	must(err)
	expected, err := r.contract.PreviewContext(opts, from, nonce, terms)
	must(err)
	if ctx != expected {
		panic("cached context mismatch")
	}
	root, err := r.contract.WatcherRoot(opts, id)
	must(err)
	keys := make([]*bls.G1, 0, len(terms.Watchers)+1)
	for _, addr := range append([]common.Address{terms.Counterparty}, terms.Watchers...) {
		key, err := r.contract.Keys(opts, addr)
		must(err)
		if key == [4][32]byte{} {
			panic("missing registered key")
		}
		keys = append(keys, decodePoint(key))
	}
	for _, log := range receipt.Logs {
		if log.Address != r.address || log.Removed || log.TxHash != tx.Hash() {
			continue
		}
		event, err := r.contract.ParseRecoveryData(*log)
		if err == nil && event.Id.Cmp(id) == 0 {
			archive, err := verifyArchive(tx.Data(), nonce, terms, ctx, keys, root, event)
			must(err)
			return archive
		}
	}
	panic("missing recovery event")
}

func verifyArchive(data []byte, nonce *big.Int, terms swap.FairSwapTerms, ctx [32]byte, keys []*bls.G1, root [32]byte, event *swap.FairSwapRecoveryData) (recoveryArchive, error) {
	var empty recoveryArchive
	contract, err := swap.FairSwapMetaData.GetAbi()
	if err != nil {
		return empty, err
	}
	method := contract.Methods["commit"]
	if !bytes.HasPrefix(data, method.ID) {
		return empty, errors.New("expected commit calldata")
	}
	args, err := method.Inputs.Unpack(data[4:])
	if err != nil {
		return empty, err
	}
	p := abi.ConvertType(args[2], new(swap.FairSwapSharing)).(*swap.FairSwapSharing)
	// Repack using the agreed terms to check every field, including row order.
	payload, err := method.Inputs.Pack(nonce, terms, *p)
	if err != nil || !bytes.Equal(payload, data[4:]) {
		return empty, errors.New("commit does not match agreed terms")
	}
	n := len(terms.Watchers)
	if n == 0 || terms.Mode >= 4 || terms.T.Sign() <= 0 || terms.T.Cmp(big.NewInt(int64(n))) > 0 ||
		len(keys) != n+1 || len(p.C) != n+1 || len(p.Cp) != n+1 || len(p.Responses) != n+1 {
		return empty, errors.New("invalid policy or sharing dimensions")
	}
	if event == nil || !slices.Equal(event.Watchers, terms.Watchers) || !slices.Equal(event.Ciphertexts, p.C) {
		return empty, errors.New("recovery event does not match commit")
	}
	calculated, paths := watcherTree(ctx, event.Watchers, event.Ciphertexts)
	if calculated != root || event.WatcherRoot != root {
		return empty, errors.New("watcher root mismatch")
	}
	proof := &fairswap.Sharing{Shat: p.Shat, Responses: p.Responses, Tag: new(bls.G2), TagCommit: new(bls.G2)}
	if err := proof.Tag.Unmarshal(flattenWords(p.Tag[:])); err != nil {
		return empty, err
	}
	if err := proof.TagCommit.Unmarshal(flattenWords(p.TagCommit[:])); err != nil {
		return empty, err
	}
	for i := range keys {
		c, cp := new(bls.G1), new(bls.G1)
		if err := c.Unmarshal(flattenWords(event.Ciphertexts[i][:])); err != nil {
			return empty, err
		}
		if err := cp.Unmarshal(flattenWords(p.Cp[i][:])); err != nil {
			return empty, err
		}
		proof.C, proof.Cp = append(proof.C, c), append(proof.Cp, cp)
	}
	if !fairswap.Verify(policy(n, int(terms.T.Int64())), keys, proof, ctx, terms.Mode >= 2) {
		return empty, errors.New("invalid public sharing proof")
	}
	return recoveryArchive{ctx, proof.C[0], proof.Tag, paths}, nil
}

func flattenWords(words [][32]byte) []byte {
	data := make([]byte, 0, 32*len(words))
	for _, w := range words {
		data = append(data, w[:]...)
	}
	return data
}
