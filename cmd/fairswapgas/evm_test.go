package main

import (
	"fmt"
	"math/big"
	"testing"

	swap "pvgss/compile/contract/FairSwap"
	ethToken "pvgss/compile/contract/PVETH"
	usdToken "pvgss/compile/contract/PVUSDT"
	bls "pvgss/crypto/bls12381"
	"pvgss/crypto/fairswap"
	"pvgss/crypto/lssspvgss/lsss"

	"github.com/ethereum/go-ethereum/accounts/abi"
	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/core/vm/runtime"
	"github.com/ethereum/go-ethereum/params"
)

// Exercise the EIP-2537 precompiles and ABI in memory. Gas measurements
// use the separate Geth devnet with Amsterdam rules.
func TestFairSwapBLS(t *testing.T) {
	cfg := &runtime.Config{ChainConfig: params.AllDevChainProtocolChanges, GasLimit: 30_000_000}
	alice, bob := common.Address{1}, common.Address{2}
	watchers := []common.Address{{3}, {4}, {5}}
	deploy := func(sender common.Address, bin string) common.Address {
		t.Helper()
		cfg.Origin = sender
		_, addr, _, err := runtime.Create(common.FromHex(bin), cfg)
		if err != nil {
			t.Fatal(err)
		}
		return addr
	}
	addr := deploy(alice, swap.FairSwapBin)
	tokens := [2]common.Address{deploy(alice, ethToken.PVETHBin), deploy(bob, usdToken.PVUSDTBin)}
	swapABI, err := swap.FairSwapMetaData.GetAbi()
	if err != nil {
		t.Fatal(err)
	}
	tokenABI, err := ethToken.PVETHMetaData.GetAbi()
	if err != nil {
		t.Fatal(err)
	}
	for i, owner := range []common.Address{alice, bob} {
		cfg.Origin = owner
		input, err := tokenABI.Pack("approve", addr, big.NewInt(100))
		if err != nil {
			t.Fatal(err)
		}
		if _, _, err := runtime.Call(tokens[i], input, cfg); err != nil {
			t.Fatal(err)
		}
	}
	call := func(t *testing.T, sender common.Address, method string, args ...any) ([]byte, error) {
		t.Helper()
		cfg.Origin = sender
		input, err := swapABI.Pack(method, args...)
		if err != nil {
			t.Fatal(err)
		}
		out, _, err := runtime.Call(addr, input, cfg)
		return out, err
	}
	run := func(t *testing.T, sender common.Address, method string, args ...any) []any {
		t.Helper()
		out, err := call(t, sender, method, args...)
		if err != nil {
			reason, _ := abi.UnpackRevert(out)
			t.Fatalf("%s: %v (%s)", method, err, reason)
		}
		values, err := swapABI.Unpack(method, out)
		if err != nil {
			t.Fatal(err)
		}
		return values
	}

	// An empty result from an address without a precompile is not success.
	cancun := *cfg.ChainConfig
	cancun.PragueTime = nil
	cfg.ChainConfig = &cancun
	if _, err := call(t, bob, "register", point(new(bls.G1).ScalarBaseMult(big.NewInt(1)))); err == nil {
		t.Fatal("registered without EIP-2537")
	}
	cfg.ChainConfig = params.AllDevChainProtocolChanges

	// (0, 2) is on the curve but outside the prime-order G1 subgroup.
	var invalid [4][32]byte
	invalid[3][31] = 2
	if _, err := call(t, bob, "register", invalid); err == nil {
		t.Fatal("accepted a key outside the subgroup")
	}
	var keys []*bls.G1
	var secrets []*big.Int
	for i, owner := range append([]common.Address{bob}, watchers...) {
		sk := big.NewInt(int64(17 + i))
		pk := new(bls.G1).ScalarBaseMult(sk)
		run(t, owner, "register", point(pk))
		keys, secrets = append(keys, pk), append(secrets, sk)
	}
	root := policy(3, 2)
	for mode := uint8(0); mode < 4; mode++ {
		for _, recovery := range []bool{false, true} {
			t.Run(fmt.Sprintf("mode=%d/recovery=%t", mode, recovery), func(t *testing.T) {
				cfg.Time += 50
				nonce := new(big.Int).SetUint64(cfg.Time)
				terms := swap.FairSwapTerms{Counterparty: bob, Tokens: tokens,
					Amounts: [2]*big.Int{big.NewInt(1), big.NewInt(2)}, Watchers: watchers,
					T: big.NewInt(2), Mode: mode, Deadline1: new(big.Int).SetUint64(cfg.Time + 10),
					Deadline2: new(big.Int).SetUint64(cfg.Time + 20)}
				ctx := run(t, alice, "previewContext", alice, nonce, terms)[0].([32]byte)
				secret := new(big.Int).Sub(bls.Order, big.NewInt(3))
				proof, err := fairswap.Share(secret, root, keys, ctx, mode%2 == 1)
				if err != nil {
					t.Fatal(err)
				}
				_, paths := watcherTree(ctx, terms.Watchers, sharing(proof).C)
				id := run(t, alice, "commit", nonce, terms, sharing(proof))[0].(*big.Int)
				run(t, bob, "lock", id)
				if _, err := call(t, alice, "release", id, point(keys[0])); err == nil {
					t.Fatal("accepted a wrong release witness")
				}
				witness := new(bls.G1).ScalarBaseMult(secret)
				if recovery {
					cfg.Time += 10
					run(t, bob, "complain", id)
					indices := []int{0, 1, 3}
					var shares []*bls.G1
					for _, i := range indices {
						k, pi, err := fairswap.Open(proof.C[i], secrets[i], ctx, i)
						if err != nil {
							t.Fatal(err)
						}
						if i > 0 {
							row := big.NewInt(int64(i))
							if _, err := call(t, watchers[i-1], "submitWatcherShare", id, row, point(k), point(keys[0]), point(pi.C2), pi.Response, paths[i]); err == nil {
								t.Fatal("accepted an incorrect watcher commitment")
							}
							try := func(sender common.Address, rp swap.FairSwapRowProof) {
								t.Helper()
								if _, err := call(t, sender, "submitWatcherShare", id, row, point(k), point(pi.C1), point(pi.C2), pi.Response, rp); err == nil {
									t.Fatal("unexpected acceptance of watcher data")
								}
							}
							wrong := paths[i]
							wrong.Ciphertext[3][0] ^= 1
							try(watchers[i-1], wrong)
							wrong = paths[i]
							wrong.Siblings = append([][32]byte(nil), wrong.Siblings...)
							wrong.Siblings[0][0] ^= 1
							try(watchers[i-1], wrong)
							wrong = paths[i]
							wrong.Siblings = wrong.Siblings[:1]
							try(watchers[i-1], wrong)
							try(bob, paths[i])
							run(t, watchers[i-1], "submitWatcherShare", id, row, point(k), point(pi.C1), point(pi.C2), pi.Response, paths[i])
							try(watchers[i-1], paths[i])
							if !run(t, bob, "isOpened", id, row)[0].(bool) {
								t.Fatal("opening bit not set")
							}
						}
						shares = append(shares, k)
					}
					witness, err = lsss.GrpRecon(root, shares, indices)
					if err != nil {
						t.Fatal(err)
					}
				}
				run(t, bob, "release", id, point(witness))
				if run(t, bob, "status", id)[0].(uint8) != 3 {
					t.Fatal("exchange did not settle")
				}
			})
		}
	}
}
