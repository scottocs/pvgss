// Package fairswap implements the pvTLC root-tag extension.
package fairswap

import (
	"crypto/rand"
	"crypto/sha256"
	"fmt"
	"math/big"

	bls "pvgss/crypto/bls12381"
	"pvgss/crypto/dleq"
	"pvgss/crypto/gsstesting"
	"pvgss/crypto/lssspvgss/lsss"
	"pvgss/crypto/node"
	"pvgss/crypto/ssspvgss/gss"
)

type Sharing struct {
	C, Cp          []*bls.G1
	Tag, TagCommit *bls.G2
	Shat           *big.Int
	Responses      []*big.Int
}

// Share binds the root tag and PVGSS ciphertexts with one Fiat-Shamir challenge.
func Share(s *big.Int, root *node.Node, keys []*bls.G1, ctx [32]byte, matrix bool) (*Sharing, error) {
	share := gss.GSSShare
	if matrix {
		share = lsss.Share
	}
	values, err := share(s, root)
	if err != nil {
		return nil, err
	}
	r, err := rand.Int(rand.Reader, bls.Order)
	if err != nil {
		return nil, err
	}
	masks, err := share(r, root)
	if err != nil {
		return nil, err
	}
	if len(values) != len(keys) {
		return nil, fmt.Errorf("key/share length mismatch")
	}
	p := &Sharing{C: make([]*bls.G1, len(keys)), Cp: make([]*bls.G1, len(keys)), Tag: new(bls.G2).ScalarBaseMult(s), TagCommit: new(bls.G2).ScalarBaseMult(r), Responses: make([]*big.Int, len(keys))}
	for i := range keys {
		p.C[i] = new(bls.G1).ScalarMult(keys[i], values[i])
		p.Cp[i] = new(bls.G1).ScalarMult(keys[i], masks[i])
	}
	c := Challenge(ctx, keys, p)
	p.Shat = response(r, c, s)
	for i := range keys {
		p.Responses[i] = response(masks[i], c, values[i])
	}
	return p, nil
}

func response(mask, c, s *big.Int) *big.Int {
	return new(big.Int).Mod(new(big.Int).Sub(mask, new(big.Int).Mul(c, s)), bls.Order)
}

// Challenge matches Solidity's fixed-width, ordered packed encoding. ctx binds
// the contract, chain, session, roles, tokens, policy, keys, mode and deadlines.
func Challenge(ctx [32]byte, keys []*bls.G1, p *Sharing) *big.Int {
	h := sha256.New()
	h.Write([]byte("PVGSS-TLC-BLS12-381-v1"))
	h.Write(ctx[:])
	for _, group := range [][]*bls.G1{keys, p.C} {
		for _, v := range group {
			h.Write(v.Marshal())
		}
	}
	h.Write(p.Tag.Marshal())
	for _, v := range p.Cp {
		h.Write(v.Marshal())
	}
	h.Write(p.TagCommit.Marshal())
	return new(big.Int).Mod(new(big.Int).SetBytes(h.Sum(nil)), bls.Order)
}

func Verify(root *node.Node, keys []*bls.G1, p *Sharing, ctx [32]byte, dual bool) bool {
	if p == nil || p.Tag == nil || p.TagCommit == nil || p.Shat == nil || len(keys) == 0 || len(p.C) != len(keys) || len(p.Cp) != len(keys) || len(p.Responses) != len(keys) {
		return false
	}
	if p.Shat.Sign() < 0 || p.Shat.Cmp(bls.Order) >= 0 {
		return false
	}
	c := Challenge(ctx, keys, p)
	for i := range keys {
		if p.Responses[i] == nil || p.Responses[i].Sign() < 0 || p.Responses[i].Cmp(bls.Order) >= 0 {
			return false
		}
		want := new(bls.G1).Add(new(bls.G1).ScalarMult(p.C[i], c), new(bls.G1).ScalarMult(keys[i], p.Responses[i]))
		if !want.Equal(p.Cp[i]) {
			return false
		}
	}
	var recovered *big.Int
	var ok bool
	var err error
	if dual {
		seed := DualSeed(ctx, keys, p)
		recovered, ok, err = gsstesting.GSSTestDualWithSeed(root, p.Responses, seed[:])
	} else {
		recovered, ok, err = gsstesting.GSSTestExact(root, p.Responses)
	}
	if err != nil || !ok || recovered.Cmp(p.Shat) != 0 {
		return false
	}
	g := new(bls.G1).ScalarBaseMult(big.NewInt(1))
	gt := new(bls.G2).ScalarBaseMult(big.NewInt(1))
	return bls.PairingCheck([]*bls.G1{g, new(bls.G1).Neg(new(bls.G1).ScalarBaseMult(c)), new(bls.G1).Neg(new(bls.G1).ScalarBaseMult(p.Shat))}, []*bls.G2{p.TagCommit, p.Tag, gt})
}

func DualSeed(ctx [32]byte, keys []*bls.G1, p *Sharing) [32]byte {
	c := Challenge(ctx, keys, p)
	data := append([]byte("PVGSS-TLC-DUAL-BLS12-381-v1"), ctx[:]...)
	data = append(data, c.FillBytes(make([]byte, 32))...)
	data = append(data, p.Shat.FillBytes(make([]byte, 32))...)
	for _, v := range p.Responses {
		data = append(data, v.FillBytes(make([]byte, 32))...)
	}
	return sha256.Sum256(data)
}

func VerifyRelease(s *bls.G1, tag *bls.G2) bool {
	if s == nil || tag == nil {
		return false
	}
	return bls.PairingCheck([]*bls.G1{s, new(bls.G1).Neg(new(bls.G1).ScalarBaseMult(big.NewInt(1)))}, []*bls.G2{new(bls.G2).ScalarBaseMult(big.NewInt(1)), tag})
}

func OpeningChallenge(ctx [32]byte, index int, c, pk, k, a, b *bls.G1) *big.Int {
	h := sha256.New()
	h.Write([]byte("PVGSS-TLC-OPEN-BLS12-381-v1"))
	h.Write(ctx[:])
	h.Write(big.NewInt(int64(index)).FillBytes(make([]byte, 32)))
	for _, p := range []*bls.G1{new(bls.G1).ScalarBaseMult(big.NewInt(1)), k, pk, c, a, b} {
		h.Write(p.Marshal())
	}
	return new(big.Int).Mod(new(big.Int).SetBytes(h.Sum(nil)), bls.Order)
}

// Open binds the DLEQ relation to the pvTLC session context and leaf row.
func Open(c *bls.G1, sk *big.Int, ctx [32]byte, index int) (*bls.G1, *dleq.DLEQProof, error) {
	inv := new(big.Int).ModInverse(sk, bls.Order)
	if inv == nil {
		return nil, nil, fmt.Errorf("invalid key")
	}
	k := new(bls.G1).ScalarMult(c, inv)
	pk := new(bls.G1).ScalarBaseMult(sk)
	r, err := rand.Int(rand.Reader, bls.Order)
	if err != nil {
		return nil, nil, err
	}
	a := new(bls.G1).ScalarBaseMult(r)
	b := new(bls.G1).ScalarMult(k, r)
	challenge := OpeningChallenge(ctx, index, c, pk, k, a, b)
	z := new(big.Int).Mod(new(big.Int).Add(r, new(big.Int).Mul(challenge, sk)), bls.Order)
	return k, &dleq.DLEQProof{C1: a, C2: b, Challenge: challenge, Response: z}, nil
}
