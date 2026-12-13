package mashhadi

import (
	"bytes"
	"crypto/rand"
	"math/big"
	"testing"

	bls "pvgss/crypto/bls12381"
	"pvgss/crypto/lssspvgss/lsss"
	"pvgss/crypto/node"
)

func policy(n, t int) *node.Node {
	root := node.NewNode(false, 3, 2, big.NewInt(0))
	w := node.NewNode(false, n, t, big.NewInt(3))
	root.Children = []*node.Node{node.NewNode(true, 0, 1, big.NewInt(1)), node.NewNode(true, 0, 1, big.NewInt(2)), w}
	for i := 0; i < n; i++ {
		w.Children = append(w.Children, node.NewNode(true, 0, 1, big.NewInt(int64(i+1))))
	}
	return root
}
func TestDistributionOpeningAndGTReconstruction(t *testing.T) {
	for _, n := range []int{2, 3, 4, 7} {
		root := policy(n, (n+1)/2)
		p, sk, err := Setup(root)
		if err != nil {
			t.Fatal(err)
		}
		secret := big.NewInt(42)
		d, err := Distribute(p, secret)
		if err != nil {
			t.Fatal(err)
		}
		if !VerifyDistribution(p, d) {
			t.Fatal("honest distribution rejected")
		}
		opened := make([]*bls.G2, len(sk))
		for i := range sk {
			opened[i], err = Open(d.Y[i], sk[i])
			if err != nil {
				t.Fatal(err)
			}
			if !VerifyOpening(p, i, d.Y[i], opened[i]) {
				t.Fatal("honest opening rejected")
			}
			if VerifyOpening(p, i, d.Y[i], new(bls.G2).Add(opened[i], p.H2)) {
				t.Fatal("false opening accepted")
			}
		}
		sets := [][]int{{0, 1}, {0}, {1}}
		for j := 1; j < 3; j++ {
			for i := 0; i < (n+1)/2; i++ {
				sets[j] = append(sets[j], i+2)
			}
		}
		for _, indices := range sets {
			weights, err := lsss.ReconstructionWeightsForRows(p.Matrix, indices)
			if err != nil {
				t.Fatal(err)
			}
			selected := make([]*bls.G2, len(indices))
			for i, k := range indices {
				selected[i] = opened[k]
			}
			recovered, err := ReconstructWithWeights(p, selected, weights)
			if err != nil || !EqualSecret(recovered, Secret(p, secret)) {
				t.Fatalf("wrong GT secret: %v", err)
			}
		}
		watch := make([]int, n)
		for i := range watch {
			watch[i] = i + 2
		}
		if _, err := lsss.ReconstructionWeightsForRows(p.Matrix, watch); err == nil {
			t.Fatal("watchers alone authorized")
		}
		insufficient := []int{0}
		for i := 0; i < (n+1)/2-1; i++ {
			insufficient = append(insufficient, i+2)
		}
		if _, err := lsss.ReconstructionWeightsForRows(p.Matrix, insufficient); err == nil {
			t.Fatal("one party with too few watchers authorized")
		}
		bad := *d
		bad.Y = append([]*bls.G2{}, d.Y...)
		bad.Y[len(bad.Y)-1] = new(bls.G2).Add(bad.Y[len(bad.Y)-1], p.H2)
		if VerifyDistribution(p, &bad) {
			t.Fatal("corrupt ciphertext accepted")
		}
		bad = *d
		bad.Commitments = append([]*bls.G1{}, d.Commitments...)
		bad.Commitments[0] = new(bls.G1).Add(bad.Commitments[0], p.H1)
		if VerifyDistribution(p, &bad) {
			t.Fatal("corrupt commitment accepted")
		}
	}
}
func TestMultiExpAgainstScalarProducts(t *testing.T) {
	for _, n := range []int{1, 2, 9, 65} {
		bases := make([]*bls.G1, n)
		coeff := make([]*big.Int, n)
		want := new(bls.G1).ScalarBaseMult(big.NewInt(0))
		for i := range bases {
			x, err := rand.Int(rand.Reader, bls.Order)
			if err != nil {
				t.Fatal(err)
			}
			bases[i] = new(bls.G1).ScalarBaseMult(x)
			coeff[i], err = rand.Int(rand.Reader, bls.Order)
			if err != nil {
				t.Fatal(err)
			}
			if i%7 == 0 {
				coeff[i] = big.NewInt(0)
			} else if i%7 == 1 {
				coeff[i] = big.NewInt(1)
			}
			want.Add(want, new(bls.G1).ScalarMult(bases[i], coeff[i]))
		}
		got := multiExp(bases, coeff)
		if !bytes.Equal(want.Marshal(), got.Marshal()) {
			t.Fatalf("MSM mismatch at n=%d", n)
		}
	}
}

// Q^2 forbids two unauthorized sets covering all participants. Enumerate small
// policies to check the exact threshold rule used by the comparison harness.
func TestCommonPolicyQ2(t *testing.T) {
	for n := 2; n <= 6; n++ {
		for _, threshold := range []int{(n + 1) / 2, n/2 + 1} {
			var unauthorized []int
			for mask := 0; mask < (1 << (n + 2)); mask++ {
				a, b := mask&1 != 0, mask&2 != 0
				count := 0
				for i := 0; i < n; i++ {
					if mask&(1<<(i+2)) != 0 {
						count++
					}
				}
				if !(a && b || (a || b) && count >= threshold) {
					unauthorized = append(unauthorized, mask)
				}
			}
			valid := true
			for _, a := range unauthorized {
				for _, b := range unauthorized {
					if a|b == (1<<(n+2))-1 {
						valid = false
					}
				}
			}
			expected := threshold <= (n+1)/2
			if valid != expected {
				t.Fatalf("Q2 mismatch n=%d,t=%d", n, threshold)
			}
		}
	}
}
