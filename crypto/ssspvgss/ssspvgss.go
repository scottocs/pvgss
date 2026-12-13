// PVGSS on GSS based on Shamir's secret sharing on G
package ssspvgss

import (
	"crypto/rand"
	"fmt"
	"math/big"
	bls "pvgss/crypto/bls12381"
	"pvgss/crypto/dleq"
	"pvgss/crypto/gsstesting"
	"pvgss/crypto/node"
	gss "pvgss/crypto/ssspvgss/gss"
	"pvgss/crypto/transcript"
)

type Proof struct {
	Cp       []*bls.G1
	Xc       *big.Int
	Shat     *big.Int
	Shatarry []*big.Int
}

func PVGSSSetup() (*big.Int, *bls.G1) {
	sk, _ := rand.Int(rand.Reader, bls.Order)
	for sk.Sign() == 0 {
		sk, _ = rand.Int(rand.Reader, bls.Order)
	}
	pk1 := new(bls.G1).ScalarBaseMult(sk)
	return sk, pk1
}

func PVGSSShare(s *big.Int, AA *node.Node, PK []*bls.G1) ([]*bls.G1, *Proof, error) {
	C := make([]*bls.G1, len(PK))
	Cp := make([]*bls.G1, len(PK))
	shares, _ := gss.GSSShare(s, AA)
	for i := 0; i < len(PK); i++ {
		C[i] = new(bls.G1).ScalarMult(PK[i], shares[i])
	}
	sp, _ := rand.Int(rand.Reader, bls.Order)
	sharesp, _ := gss.GSSShare(sp, AA)
	for i := 0; i < len(PK); i++ {
		Cp[i] = new(bls.G1).ScalarMult(PK[i], sharesp[i])
	}
	c := transcript.SharingChallenge(AA, PK, C, Cp)
	temp := new(big.Int).Mul(c, s)
	temp.Mod(temp, bls.Order)
	shat := new(big.Int).Sub(sp, temp)
	shat.Mod(shat, bls.Order)
	shatarray := make([]*big.Int, len(PK))
	for i := 0; i < len(PK); i++ {
		temp := new(big.Int).Mul(c, shares[i])
		temp.Mod(temp, bls.Order)
		shatarray[i] = new(big.Int).Sub(sharesp[i], temp)
		shatarray[i].Mod(shatarray[i], bls.Order)
	}
	prfs := &Proof{
		Cp:       Cp,
		Xc:       c,
		Shat:     shat,
		Shatarry: shatarray,
	}
	return C, prfs, nil
}

func PVGSSVerify(C []*bls.G1, prfs *Proof, root *node.Node, PK []*bls.G1) (bool, error) {
	return verifyWithGSSTest(C, prfs, root, PK, gsstesting.GSSTest)
}

func PVGSSVerifyExact(C []*bls.G1, prfs *Proof, root *node.Node, PK []*bls.G1) (bool, error) {
	return verifyWithGSSTest(C, prfs, root, PK, gsstesting.GSSTestExact)
}

func PVGSSVerifyDual(C []*bls.G1, prfs *Proof, root *node.Node, PK []*bls.G1) (bool, error) {
	dualTest := func(root *node.Node, shares []*big.Int) (*big.Int, bool, error) {
		seed := transcript.DualTestSeed(root, shares, PK, C, prfs.Cp)
		return gsstesting.GSSTestDualWithSeed(root, shares, seed)
	}
	return verifyWithGSSTest(C, prfs, root, PK, dualTest)
}

func verifyWithGSSTest(C []*bls.G1, prfs *Proof, root *node.Node, PK []*bls.G1, gssTest func(*node.Node, []*big.Int) (*big.Int, bool, error)) (bool, error) {
	if prfs == nil || root == nil || len(C) == 0 || len(C) != len(PK) ||
		len(C) != len(prfs.Cp) || len(C) != len(prfs.Shatarry) {
		return false, fmt.Errorf("invalid PVGSS transcript dimensions")
	}
	expectedChallenge := transcript.SharingChallenge(root, PK, C, prfs.Cp)
	if prfs.Xc == nil || prfs.Xc.Cmp(expectedChallenge) != 0 {
		return false, fmt.Errorf("Fiat-Shamir challenge mismatch")
	}
	for i := 0; i < len(C); i++ {
		left := prfs.Cp[i]
		temp1 := new(bls.G1).ScalarMult(C[i], prfs.Xc)
		temp2 := new(bls.G1).ScalarMult(PK[i], prfs.Shatarry[i])
		right := new(bls.G1).Add(temp1, temp2)
		if !left.Equal(right) {
			return false, fmt.Errorf("check nizk proof fails")
		}
	}
	recoverShat, valid, err := gssTest(root, prfs.Shatarry)
	if err != nil {
		return false, fmt.Errorf("GSS testing fails: %w", err)
	}
	if !valid {
		return false, fmt.Errorf("GSS testing rejects the proof responses")
	}
	if prfs.Shat.Cmp(recoverShat) != 0 {
		return false, fmt.Errorf("reconstruct shat dont match")
	}
	return true, nil
}

func PVGSSPreRecon(C *bls.G1, sk *big.Int) (*bls.G1, *dleq.DLEQProof, error) {
	skInv := new(big.Int).ModInverse(sk, bls.Order)
	if skInv == nil {
		return nil, nil, fmt.Errorf("no inverse for sk")
	}
	if new(big.Int).Mod(new(big.Int).Mul(sk, skInv), bls.Order).Cmp(big.NewInt(1)) != 0 {
		return nil, nil, fmt.Errorf("inverse for sk is wrong")
	}
	if skInv.Cmp(big.NewInt(0)) == -1 {
		return nil, nil, fmt.Errorf("inverse for sk is neg")
	}
	decShare := new(bls.G1).ScalarMult(C, skInv)

	// Prove log_g(pk1) = log_decShare(C) = sk.
	g1 := new(bls.G1).ScalarBaseMult(big.NewInt(1))
	pk1 := new(bls.G1).ScalarMult(g1, sk)
	powers := &dleq.Powers{
		G1: pk1,
		G2: C,
	}
	proof, err := dleq.DLEQProve(g1, decShare, sk, powers)
	if err != nil {
		return nil, nil, fmt.Errorf("failed to generate DLEQ proof: %v", err)
	}

	return decShare, proof, nil
}

func PVGSSKeyVrf(C, decShare *bls.G1, pk1 *bls.G1, proof *dleq.DLEQProof) (bool, error) {
	g1 := new(bls.G1).ScalarBaseMult(big.NewInt(1))
	powers := &dleq.Powers{
		G1: pk1,
		G2: C,
	}
	if !dleq.DLEQVerify(g1, decShare, powers, proof) {
		return false, fmt.Errorf("DLEQ verification failed")
	}

	return true, nil
}

func PVGSSRecon(RAA *node.Node, Q []*bls.G1) (*bls.G1, error) {
	S, _, _ := gss.GrpGSSRecon(RAA, Q)
	return S, nil
}

func PrepareReconWeights(RAA *node.Node) ([]*big.Int, error) {
	return gss.PrepareGrpReconWeights(RAA)
}

func PVGSSReconWithWeights(Q []*bls.G1, weights []*big.Int) (*bls.G1, error) {
	return gss.GrpGSSReconWithWeights(Q, weights)
}
