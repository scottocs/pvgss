package main

import (
	"math/big"
	"testing"

	bls "pvgss/crypto/bls12381"
	"pvgss/crypto/mashhadi"
	"pvgss/crypto/node"
	"pvgss/crypto/ssspvgss"
)

var sinkGT *bls.GT

// All schemes use the same public reconstruction coefficients for A and the
// first t watchers. For this tree the coefficients can be computed locally,
// without generic Gaussian elimination. Coefficient preparation is untimed.
func recoveryWeights(t int) []*big.Int {
	path := node.NewNode(false, 2, 2, big.NewInt(0))
	w := node.NewNode(false, t, t, big.NewInt(3))
	path.Children = []*node.Node{node.NewNode(true, 0, 1, big.NewInt(1)), w}
	for i := 0; i < t; i++ {
		w.Children = append(w.Children, node.NewNode(true, 0, 1, big.NewInt(int64(i+1))))
	}
	weights, err := ssspvgss.PrepareReconWeights(path)
	must(err)
	return weights
}

func makeMashhadiBenches(n int) []benchCase {
	t := benchmarkThreshold(n)
	root, _, _ := dexAccessTree(n, t)
	p, sk, err := mashhadi.Setup(root)
	must(err)
	secret := randomScalar()
	d, err := mashhadi.Distribute(p, secret)
	must(err)
	if !mashhadi.VerifyDistribution(p, d) {
		panic("Mashhadi distribution rejected")
	}
	opened := make([]*bls.G2, len(sk))
	for i := range sk {
		opened[i], err = mashhadi.Open(d.Y[i], sk[i])
		must(err)
		if !mashhadi.VerifyOpening(p, i, d.Y[i], opened[i]) {
			panic("Mashhadi opening rejected")
		}
	}
	q := append([]*bls.G2{opened[0]}, opened[2:t+2]...)
	weights := recoveryWeights(t)
	got, err := mashhadi.ReconstructWithWeights(p, q, weights)
	must(err)
	if !mashhadi.EqualSecret(got, mashhadi.Secret(p, secret)) {
		panic("Mashhadi reconstruction failed")
	}
	const name = "Mashhadi (Type 3)"
	return []benchCase{
		{"3", name, "Distribute", n, func(b *testing.B) {
			b.ReportAllocs()
			for i := 0; i < b.N; i++ {
				value, err := mashhadi.Distribute(p, secret)
				must(err)
				sinkProof = value
			}
		}},
		{"4", name, "VerifyDistribution", n, func(b *testing.B) {
			b.ReportAllocs()
			for i := 0; i < b.N; i++ {
				if !mashhadi.VerifyDistribution(p, d) {
					panic("Mashhadi verification failed")
				}
				sinkBool = true
			}
		}},
		{"5", name, "m*VerifyOpening", n, func(b *testing.B) {
			b.ReportAllocs()
			for i := 0; i < b.N; i++ {
				for j := range opened {
					if !mashhadi.VerifyOpening(p, j, d.Y[j], opened[j]) {
						panic("Mashhadi opening verification failed")
					}
					sinkBool = true
				}
			}
		}},
		{"6", name, "Reconstruct", n, func(b *testing.B) {
			b.ReportAllocs()
			for i := 0; i < b.N; i++ {
				s, err := mashhadi.ReconstructWithWeights(p, q, weights)
				must(err)
				sinkGT = s
			}
		}},
	}
}
