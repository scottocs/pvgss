package main

import (
	"bytes"
	"encoding/json"
	"math/big"
	"math/rand"
	"os/exec"
	"strings"
	"testing"

	bls "pvgss/crypto/bls12381"

	"github.com/ethereum/go-ethereum/accounts/abi"
	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/core/vm/runtime"
)

// Compile a test-only wrapper for the exact branch and the original
// Lagrange check. The wrapper is never part of the deployed contract.
func TestExactEquivalence(t *testing.T) {
	if _, err := exec.LookPath("solc"); err != nil {
		t.Skip("requires solc")
	}
	cmd := exec.Command("solc", "--via-ir", "--evm-version", "paris", "--optimize", "--optimize-runs", "1", "--base-path", ".", "--combined-json", "abi,bin-runtime", "-")
	cmd.Dir = "../.."
	cmd.Stdin = strings.NewReader(`// SPDX-License-Identifier: MIT
pragma solidity ^0.8.25;
import "compile/contract/FairSwap/FairSwap.sol";
contract CheckExact is FairSwap {
    function check(uint256[] calldata h, uint256 t, uint256 root, bool original) external view {
        if (!original) {
            _testShares(h,t,root,false,0);
            return;
        }
        uint256[] memory w = h[1:];
        require(root == addmod(mulmod(2,h[0],Q),Q-_interpolate(w,t,0),Q));
        for (uint256 i=t; i<w.length; i++) require(w[i] == _interpolate(w,t,i+1));
    }
}`)
	data, err := cmd.Output()
	if err != nil {
		if e, ok := err.(*exec.ExitError); ok {
			t.Fatal(string(e.Stderr))
		}
		t.Fatal(err)
	}
	var result struct {
		Contracts map[string]struct {
			ABI  json.RawMessage
			Code string `json:"bin-runtime"`
		}
	}
	if err := json.Unmarshal(data, &result); err != nil {
		t.Fatal(err)
	}
	spec := result.Contracts["<stdin>:CheckExact"]
	code := common.FromHex(spec.Code)
	if len(code) == 0 {
		t.Fatal("missing runtime")
	}
	api, err := abi.JSON(bytes.NewReader(spec.ABI))
	if err != nil {
		t.Fatal(err)
	}
	rng := rand.New(rand.NewSource(1))
	q := bls.Order
	one := big.NewInt(1)
	cases := 0
	for _, n := range []int{1, 2, 3, 7, 10, 15, 19, 28} {
		for threshold := 1; threshold <= n; threshold++ {
			coeff := make([]*big.Int, threshold)
			for i := range coeff {
				coeff[i] = new(big.Int).Rand(rng, q)
			}
			h := make([]*big.Int, n+1)
			h[0] = new(big.Int).Rand(rng, q)
			root := new(big.Int).Lsh(h[0], 1)
			root.Sub(root, coeff[0]).Mod(root, q)
			for i := 1; i <= n; i++ {
				x := big.NewInt(int64(i))
				v := new(big.Int)
				for j := len(coeff) - 1; j >= 0; j-- {
					v.Mul(v, x).Add(v, coeff[j]).Mod(v, q)
				}
				h[i] = v
			}
			check := func(want bool) {
				t.Helper()
				for _, old := range []bool{true, false} {
					input, err := api.Pack("check", h, big.NewInt(int64(threshold)), root, old)
					if err != nil {
						t.Fatal(err)
					}
					_, _, err = runtime.Execute(code, input, &runtime.Config{GasLimit: 60_000_000})
					if (err == nil) != want {
						t.Fatalf("n=%d t=%d original=%t expected=%t error=%v", n, threshold, old, want, err)
					}
				}
				cases++
			}
			check(true)
			for _, i := range []int{0, 1, n} {
				h[i].Add(h[i], one).Mod(h[i], q)
				check(false)
				h[i].Sub(h[i], one).Mod(h[i], q)
			}
			root.Add(root, one).Mod(root, q)
			check(false)
		}
	}
	t.Logf("%d vectors checked against both implementations", cases)
}
