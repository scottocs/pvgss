package main

import (
	"math/big"
	"testing"

	bls "pvgss/crypto/bls12381"
	"pvgss/crypto/lssspvgss/lsss"
)

func TestRecoveryWeightsSatisfyMSP(t *testing.T) {
	for n := 2; n <= 12; n++ {
		for threshold := 1; threshold <= n; threshold++ {
			root, _, _ := dexAccessTree(n, threshold)
			matrix := lsss.Convert(root)
			weights := recoveryWeights(threshold)
			for col := range matrix[0] {
				sum := new(big.Int)
				for i, w := range weights {
					row := 0
					if i > 0 {
						row = i + 1
					}
					sum.Add(sum, new(big.Int).Mul(w, matrix[row][col]))
				}
				sum.Mod(sum, bls.Order)
				want := int64(0)
				if col == 0 {
					want = 1
				}
				if sum.Cmp(big.NewInt(want)) != 0 {
					t.Fatalf("n=%d t=%d col=%d: reconstruction weights do not recover root", n, threshold, col)
				}
			}
		}
	}
}
