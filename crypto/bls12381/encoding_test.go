package bls12381

import (
	"bytes"
	"math/big"
	"testing"

	"github.com/consensys/gnark-crypto/ecc/bls12-381/fp"
)

func TestEIP2537Encoding(t *testing.T) {
	for _, k := range []*big.Int{big.NewInt(0), big.NewInt(1), new(big.Int).Sub(Order, big.NewInt(1)), Order} {
		g1 := new(G1).ScalarBaseMult(k).Marshal()
		g2 := new(G2).ScalarBaseMult(k).Marshal()
		var a G1
		var b G2
		if len(g1) != 128 || a.Unmarshal(g1) != nil || !bytes.Equal(a.Marshal(), g1) {
			t.Fatalf("invalid G1 round trip for scalar %v", k)
		}
		if len(g2) != 256 || b.Unmarshal(g2) != nil || !bytes.Equal(b.Marshal(), g2) {
			t.Fatalf("invalid G2 round trip for scalar %v", k)
		}
		infinity := k.Sign() == 0 || k.Cmp(Order) == 0
		if bytes.Equal(g1, make([]byte, 128)) != infinity || bytes.Equal(g2, make([]byte, 256)) != infinity {
			t.Fatalf("wrong infinity encoding for scalar %v", k)
		}
	}
}

func TestRejectInvalidPoints(t *testing.T) {
	g := new(G1).ScalarBaseMult(big.NewInt(1))
	original := g.Marshal()
	badPadding := bytes.Clone(original)
	badPadding[64] = 1
	noncanonical := make([]byte, 128)
	fp.Modulus().FillBytes(noncanonical[:64])
	offCurve := make([]byte, 128)
	offCurve[127] = 1
	otherSubgroup := make([]byte, 128)
	otherSubgroup[127] = 2 // (0,2) has order three.
	for _, data := range [][]byte{original[:64], append(bytes.Clone(original), 0), badPadding, noncanonical, offCurve, otherSubgroup} {
		if g.Unmarshal(data) == nil || !bytes.Equal(g.Marshal(), original) {
			t.Fatalf("invalid G1 encoding accepted or receiver modified: %x", data)
		}
	}
	g2 := new(G2).ScalarBaseMult(big.NewInt(1)).Marshal()
	g2[192] = 1
	if new(G2).Unmarshal(g2) == nil || new(G2).Unmarshal(g2[:128]) == nil {
		t.Fatal("invalid G2 encoding accepted")
	}
}
