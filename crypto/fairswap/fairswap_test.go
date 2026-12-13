package fairswap

import (
	"math/big"
	bls "pvgss/crypto/bls12381"
	"pvgss/crypto/lssspvgss/lsss"
	"pvgss/crypto/node"
	"pvgss/crypto/ssspvgss"
	"testing"
)

func TestJointRootAndRecovery(t *testing.T) {
	root := node.NewNode(false, 2, 2, big.NewInt(0))
	watchers := node.NewNode(false, 3, 2, big.NewInt(2))
	root.Children = []*node.Node{node.NewNode(true, 0, 1, big.NewInt(1)), watchers}
	for i := 0; i < 3; i++ {
		watchers.Children = append(watchers.Children, node.NewNode(true, 0, 1, big.NewInt(int64(i+1))))
	}
	sk := make([]*big.Int, 4)
	pk := make([]*bls.G1, 4)
	for i := range sk {
		sk[i], pk[i] = ssspvgss.PVGSSSetup()
	}
	ctx := [32]byte{1}
	other := [32]byte{2}
	for _, matrix := range []bool{false, true} {
		p, err := Share(big.NewInt(42), root, pk, ctx, matrix)
		if err != nil {
			t.Fatal(err)
		}
		for _, dual := range []bool{false, true} {
			if !Verify(root, pk, p, ctx, dual) {
				t.Fatal("honest proof rejected")
			}
			if Verify(root, pk, p, other, dual) {
				t.Fatal("cross-session replay accepted")
			}
		}
		secret := new(bls.G1).ScalarBaseMult(big.NewInt(42))
		if !VerifyRelease(secret, p.Tag) || VerifyRelease(new(bls.G1).ScalarBaseMult(big.NewInt(43)), p.Tag) {
			t.Fatal("release verification")
		}
		indices := []int{0, 1, 2}
		shares := make([]*bls.G1, len(indices))
		for j, i := range indices {
			var openingErr error
			shares[j], _, openingErr = Open(p.C[i], sk[i], ctx, i)
			if openingErr != nil {
				t.Fatal(openingErr)
			}
		}
		recovered, err := lsss.GrpRecon(root, shares, indices)
		if err != nil || !VerifyRelease(recovered, p.Tag) {
			t.Fatalf("watcher recovery failed: %v", err)
		}
		if _, err := lsss.ReconstructionWeightsForRows(lsss.Convert(root), []int{0, 1}); err == nil {
			t.Fatal("under-threshold set authorized")
		}
		if _, err := lsss.ReconstructionWeightsForRows(lsss.Convert(root), []int{1, 2, 3}); err == nil {
			t.Fatal("watchers alone authorized")
		}
		tag := p.Tag
		p.Tag = new(bls.G2).ScalarBaseMult(big.NewInt(43))
		if Verify(root, pk, p, ctx, false) {
			t.Fatal("unbound tag accepted")
		}
		p.Tag = tag
		original := p.Responses[3]
		p.Responses[3] = new(big.Int).Mod(new(big.Int).Add(original, big.NewInt(1)), bls.Order)
		if Verify(root, pk, p, ctx, false) || Verify(root, pk, p, ctx, true) {
			t.Fatal("inconsistent leaf accepted")
		}
	}
}
