package mashhadi

import (
	"math/big"
	bls "pvgss/crypto/bls12381"
)

// multiExp is a variable-time, public-scalar Pippenger MSM using the same G1
// backend as PVGSS. Zero/one coefficients are handled without scalar multiplies.
// No secret scalar is processed here: all coefficients are the public MSP rows.
func multiExp(points []*bls.G1, coefficients []*big.Int) *bls.G1 {
	out := new(bls.G1).ScalarBaseMult(big.NewInt(0))
	var bases []*bls.G1
	var scalars [][32]byte
	maxBits := 0
	for i, c := range coefficients {
		if c.Sign() == 0 {
			continue
		}
		if c.Cmp(big.NewInt(1)) == 0 {
			out.Add(out, points[i])
			continue
		}
		var encoded [32]byte
		c.FillBytes(encoded[:])
		bases = append(bases, points[i])
		scalars = append(scalars, encoded)
		if c.BitLen() > maxBits {
			maxBits = c.BitLen()
		}
	}
	if len(bases) == 0 {
		return out
	}
	if len(bases) == 1 {
		return out.Add(out, new(bls.G1).ScalarMult(bases[0], new(big.Int).SetBytes(scalars[0][:])))
	}
	width := 4
	if len(bases) >= 64 {
		width = 6
	}
	windows := (maxBits + width - 1) / width
	mask := (1 << width) - 1
	acc := new(bls.G1).ScalarBaseMult(big.NewInt(0))
	buckets := make([]*bls.G1, 1<<width)
	for window := windows - 1; window >= 0; window-- {
		if window != windows-1 {
			for j := 0; j < width; j++ {
				acc.Add(acc, acc)
			}
		}
		for j := range buckets {
			buckets[j] = nil
		}
		bit := window * width
		index := 31 - bit/8
		shift := uint(bit % 8)
		for i, c := range scalars {
			digit := int(c[index] >> shift)
			if int(shift)+width > 8 && index > 0 {
				digit |= int(c[index-1]) << (8 - shift)
			}
			digit &= mask
			if digit == 0 {
				continue
			}
			if buckets[digit] == nil {
				buckets[digit] = new(bls.G1).Set(bases[i])
			} else {
				buckets[digit].Add(buckets[digit], bases[i])
			}
		}
		var running *bls.G1
		for j := len(buckets) - 1; j > 0; j-- {
			if buckets[j] != nil {
				if running == nil {
					running = new(bls.G1).Set(buckets[j])
				} else {
					running.Add(running, buckets[j])
				}
			}
			if running != nil {
				acc.Add(acc, running)
			}
		}
	}
	return out.Add(out, acc)
}
