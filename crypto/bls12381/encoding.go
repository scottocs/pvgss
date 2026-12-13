package bls12381

import (
	"errors"

	curve "github.com/consensys/gnark-crypto/ecc/bls12-381"
	"github.com/consensys/gnark-crypto/ecc/bls12-381/fp"
)

// EIP-2537 uses big-endian 64-byte field elements, including 16 zero
// padding bytes. Infinity has all-zero coordinates in both groups.
const fieldSize = 64

func encode(elements ...*fp.Element) []byte {
	out := make([]byte, fieldSize*len(elements))
	for i, v := range elements {
		raw := v.Bytes()
		copy(out[(i+1)*fieldSize-fp.Bytes:], raw[:])
	}
	return out
}

func decode(data []byte, elements ...*fp.Element) error {
	if len(data) != fieldSize*len(elements) {
		return errors.New("bls12381: wrong point length")
	}
	const padding = fieldSize - fp.Bytes
	for _, v := range elements {
		if [padding]byte(data[:padding]) != [padding]byte{} {
			return errors.New("bls12381: nonzero coordinate padding")
		}
		if err := v.SetBytesCanonical(data[padding:fieldSize]); err != nil {
			return err
		}
		data = data[fieldSize:]
	}
	return nil
}

func (g *G1) Marshal() []byte {
	var p curve.G1Affine
	p.FromJacobian(&g.p)
	return encode(&p.X, &p.Y)
}

func (g *G1) Unmarshal(data []byte) error {
	var p curve.G1Affine
	if err := decode(data, &p.X, &p.Y); err != nil {
		return err
	}
	if !p.IsOnCurve() || !p.IsInSubGroup() {
		return errors.New("bls12381: invalid G1 point")
	}
	g.p.FromAffine(&p)
	return nil
}

// Marshal uses EIP-2537 coefficient order c0 || c1 for each Fp2 coordinate.
func (g *G2) Marshal() []byte {
	return encode(&g.p.X.A0, &g.p.X.A1, &g.p.Y.A0, &g.p.Y.A1)
}

func (g *G2) Unmarshal(data []byte) error {
	var p curve.G2Affine
	if err := decode(data, &p.X.A0, &p.X.A1, &p.Y.A0, &p.Y.A1); err != nil {
		return err
	}
	if !p.IsOnCurve() || !p.IsInSubGroup() {
		return errors.New("bls12381: invalid G2 point")
	}
	g.p = p
	return nil
}
