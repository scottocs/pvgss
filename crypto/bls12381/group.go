// Package bls12381 provides the prime-order groups used by PVGSS.
// Points have private coordinates so that external inputs go through decoding
// and subgroup checks before they can be used in a proof or pairing.
package bls12381

import (
	"math/big"

	curve "github.com/consensys/gnark-crypto/ecc/bls12-381"
	"github.com/consensys/gnark-crypto/ecc/bls12-381/fr"
)

// Order is the scalar field modulus. Treat it as read-only.
var Order = fr.Modulus()

// Keep G1 in Jacobian form for repeated additions in reconstruction and MSM.
type G1 struct{ p curve.G1Jac }
type G2 struct{ p curve.G2Affine }
type GT = curve.GT

func (g *G1) ScalarBaseMult(k *big.Int) *G1 {
	g.p.ScalarMultiplicationBase(k)
	return g
}

func (g *G1) ScalarMult(a *G1, k *big.Int) *G1 {
	g.p.ScalarMultiplication(&a.p, k)
	return g
}

func (g *G1) Add(a, b *G1) *G1 {
	// The receiver may alias either input.
	sum := a.p
	sum.AddAssign(&b.p)
	g.p = sum
	return g
}

func (g *G1) Neg(a *G1) *G1 {
	g.p.Neg(&a.p)
	return g
}

func (g *G1) Set(a *G1) *G1 {
	*g = *a
	return g
}

func (g *G1) Equal(a *G1) bool { return g.p.Equal(&a.p) }
func (g *G1) String() string   { return g.p.String() }

func (g *G2) ScalarBaseMult(k *big.Int) *G2 {
	g.p.ScalarMultiplicationBase(k)
	return g
}

func (g *G2) ScalarMult(a *G2, k *big.Int) *G2 {
	g.p.ScalarMultiplication(&a.p, k)
	return g
}

func (g *G2) Add(a, b *G2) *G2 {
	g.p.Add(&a.p, &b.p)
	return g
}

func Pair(a *G1, b *G2) *GT {
	var p curve.G1Affine
	p.FromJacobian(&a.p)
	gt, err := curve.Pair([]curve.G1Affine{p}, []curve.G2Affine{b.p})
	if err != nil {
		// The library requires equal, nonempty slices, guaranteed above.
		panic(err)
	}
	return &gt
}

func PairingCheck(a []*G1, b []*G2) bool {
	if len(a) == 0 || len(a) != len(b) {
		return false
	}
	p := make([]curve.G1Affine, len(a))
	q := make([]curve.G2Affine, len(b))
	for i := range a {
		if a[i] == nil || b[i] == nil {
			return false
		}
		p[i].FromJacobian(&a[i].p)
		q[i] = b[i].p
	}
	ok, err := curve.PairingCheck(p, q)
	return err == nil && ok
}
