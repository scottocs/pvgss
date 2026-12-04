// Package mashhadi implements Section 4 of Mashhadi (2017),
// DOI 10.1016/j.ins.2016.10.040, over Type-3 BN128. Commitments use G1,
// ciphertexts/openings use G2, and public keys have matching components.
// The source's Type-1 security theorem is not proved for this port.
package mashhadi

import (
	"bytes"
	"crypto/rand"
	"fmt"
	"math/big"

	bn "pvgss/bn128"
	"pvgss/crypto/lssspvgss/lsss"
	"pvgss/crypto/node"
)

type PublicKey struct {
	H1 *bn.G1
	H2 *bn.G2
}
type Parameters struct {
	Root   *node.Node
	Matrix [][]*big.Int
	H1     *bn.G1
	H2     *bn.G2
	Keys   []PublicKey
}
type Distribution struct {
	Y           []*bn.G2
	Commitments []*bn.G1
}

// Setup and independent generator/key generation are outside the timed phases.
func Setup(root *node.Node) (*Parameters, []*big.Int, error) {
	if root == nil {
		return nil, nil, fmt.Errorf("nil policy")
	}
	matrix := lsss.Convert(root)
	if len(matrix) == 0 {
		return nil, nil, fmt.Errorf("empty MSP")
	}
	alpha, err := nonzero()
	if err != nil {
		return nil, nil, err
	}
	p := &Parameters{Root: root, Matrix: matrix, H1: new(bn.G1).ScalarBaseMult(alpha), H2: new(bn.G2).ScalarBaseMult(alpha), Keys: make([]PublicKey, len(matrix))}
	// alpha is setup randomness; only the group generators are retained.
	sk := make([]*big.Int, len(matrix))
	for i := range sk {
		sk[i], err = nonzero()
		if err != nil {
			return nil, nil, err
		}
		p.Keys[i] = PublicKey{new(bn.G1).ScalarMult(p.H1, sk[i]), new(bn.G2).ScalarMult(p.H2, sk[i])}
	}
	return p, sk, nil
}
func nonzero() (*big.Int, error) {
	for {
		s, err := rand.Int(rand.Reader, bn.Order)
		if err != nil || s.Sign() != 0 {
			return s, err
		}
	}
}

// Distribute includes matrix construction and the proof C_j = g^{rho_j}
// from Sec. 4.2, with the commitment definition in Lemma 1 and Sec. 5.3.
func Distribute(p *Parameters, s *big.Int) (*Distribution, error) {
	matrix := lsss.Convert(p.Root)
	if len(matrix) != len(p.Keys) || len(matrix) == 0 {
		return nil, fmt.Errorf("invalid dimensions")
	}
	rho := make([]*big.Int, len(matrix[0]))
	rho[0] = new(big.Int).Set(s)
	for j := 1; j < len(rho); j++ {
		var err error
		rho[j], err = rand.Int(rand.Reader, bn.Order)
		if err != nil {
			return nil, err
		}
	}
	out := &Distribution{Y: make([]*bn.G2, len(matrix)), Commitments: make([]*bn.G1, len(rho))}
	for j := range rho {
		out.Commitments[j] = new(bn.G1).ScalarBaseMult(rho[j])
	}
	for i, row := range matrix {
		value := new(big.Int)
		term := new(big.Int)
		for j, m := range row {
			if m.Sign() != 0 {
				term.Mul(m, rho[j])
				value.Add(value, term)
				value.Mod(value, bn.Order)
			}
		}
		out.Y[i] = new(bn.G2).ScalarMult(p.Keys[i].H2, value)
	}
	return out, nil
}

// VerifyDistribution checks every row separately. Each equality uses a
// two-term pairing product with one final exponentiation. Row commitments use
// Pippenger MSM; no per-transcript row products are cached outside this call.
func VerifyDistribution(p *Parameters, d *Distribution) bool {
	if d == nil || len(d.Y) != len(p.Matrix) || len(d.Commitments) != len(p.Matrix[0]) {
		return false
	}
	minusG := new(bn.G1).Neg(new(bn.G1).ScalarBaseMult(big.NewInt(1)))
	for i, row := range p.Matrix {
		x := multiExp(d.Commitments, row)
		if !bn.PairingCheck([]*bn.G1{x, minusG}, []*bn.G2{p.Keys[i].H2, d.Y[i]}) {
			return false
		}
	}
	return true
}

func Open(y *bn.G2, sk *big.Int) (*bn.G2, error) {
	inv := new(big.Int).ModInverse(sk, bn.Order)
	if inv == nil {
		return nil, fmt.Errorf("invalid private key")
	}
	return new(bn.G2).ScalarMult(y, inv), nil
}
func VerifyOpening(p *Parameters, index int, y, share *bn.G2) bool {
	if index < 0 || index >= len(p.Keys) || y == nil || share == nil {
		return false
	}
	return bn.PairingCheck([]*bn.G1{p.Keys[index].H1, new(bn.G1).Neg(p.H1)}, []*bn.G2{share, y})
}

// ReconstructWithWeights includes the final pairing specified in Sec. 4.4.
// Weight computation and decryption/verification are separate benchmark phases.
func ReconstructWithWeights(p *Parameters, shares []*bn.G2, weights []*big.Int) (*bn.GT, error) {
	if len(shares) == 0 || len(shares) != len(weights) {
		return nil, fmt.Errorf("invalid reconstruction set")
	}
	hs := new(bn.G2).ScalarBaseMult(big.NewInt(0))
	for i, s := range shares {
		if s == nil || weights[i] == nil {
			return nil, fmt.Errorf("nil reconstruction input")
		}
		hs.Add(hs, new(bn.G2).ScalarMult(s, weights[i]))
	}
	return bn.Pair(p.H1, hs), nil
}
func Secret(p *Parameters, s *big.Int) *bn.GT { return bn.Pair(p.H1, new(bn.G2).ScalarMult(p.H2, s)) }
func EqualSecret(a, b *bn.GT) bool            { return bytes.Equal(a.Marshal(), b.Marshal()) }
