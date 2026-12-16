package main

import (
	"math/big"

	swap "pvgss/compile/contract/FairSwap"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/core/types"
	"github.com/ethereum/go-ethereum/crypto"
)

// Watcher row numbers start at 1. Row 0 belongs to the counterparty.
func watcherTree(ctx [32]byte, watchers []common.Address, c [][4][32]byte) ([32]byte, []swap.FairSwapRowProof) {
	if len(watchers) == 0 || len(c) != len(watchers)+1 {
		panic("invalid recovery rows")
	}
	paths := make([]swap.FairSwapRowProof, len(c))
	nodes := make([][32]byte, len(watchers))
	for i, w := range watchers {
		row := i + 1
		p := c[row]
		paths[row].Ciphertext = p
		index := common.BigToHash(big.NewInt(int64(row)))
		addr := common.BytesToHash(w.Bytes())
		nodes[i] = crypto.Keccak256Hash(ctx[:], index[:], addr[:], p[0][:], p[1][:], p[2][:], p[3][:])
	}
	for depth := 0; len(nodes) > 1; depth++ {
		for i := range watchers {
			pos := i >> depth
			other := pos ^ 1
			if other >= len(nodes) {
				other = pos
			}
			paths[i+1].Siblings = append(paths[i+1].Siblings, nodes[other])
		}
		for i := 0; i < len(nodes); i += 2 {
			j := min(i+1, len(nodes)-1)
			nodes[i/2] = crypto.Keccak256Hash(nodes[i][:], nodes[j][:])
		}
		nodes = nodes[:(len(nodes)+1)/2]
	}
	return nodes[0], paths
}

// Recover only from the contract's verified opening event in the successful receipt.
func (r *runner) readOpening(receipt *types.Receipt, id, row *big.Int) [4][32]byte {
	ok, err := r.contract.IsOpened(nil, id, row)
	must(err)
	if !ok || receipt.Status != 1 {
		panic("missing accepted opening")
	}
	for _, l := range receipt.Logs {
		if l.Address != r.address || l.Removed || l.TxHash != receipt.TxHash {
			continue
		}
		event, err := r.contract.ParseWatcherOpened(*l)
		if err == nil && event.Id.Cmp(id) == 0 && event.Row.Cmp(row) == 0 {
			return event.Point
		}
	}
	panic("missing watcher event")
}
