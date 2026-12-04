// Package fairswap implements the application-specific root-tag extension.
package fairswap

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"fmt"
	"math/big"

	bn "pvgss/bn128"
	"pvgss/crypto/dleq"
	"pvgss/crypto/gsstesting"
	"pvgss/crypto/lssspvgss/lsss"
	"pvgss/crypto/node"
	"pvgss/crypto/ssspvgss/gss"
)

type Sharing struct {
	C, Cp          []*bn.G1
	Tag, TagCommit *bn.G2
	Shat           *big.Int
	Responses      []*big.Int
}

// Share binds the root tag and PVGSS ciphertexts with one Fiat-Shamir challenge.
func Share(s *big.Int, root *node.Node, keys []*bn.G1, ctx [32]byte, matrix bool) (*Sharing, error) {
	share := gss.GSSShare
	if matrix {
		share = lsss.Share
	}
	values, err := share(s, root)
	if err != nil {
		return nil, err
	}
	r, err := rand.Int(rand.Reader, bn.Order)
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
	p := &Sharing{C: make([]*bn.G1, len(keys)), Cp: make([]*bn.G1, len(keys)), Tag: new(bn.G2).ScalarBaseMult(s), TagCommit: new(bn.G2).ScalarBaseMult(r), Responses: make([]*big.Int, len(keys))}
	for i := range keys {
		p.C[i] = new(bn.G1).ScalarMult(keys[i], values[i])
		p.Cp[i] = new(bn.G1).ScalarMult(keys[i], masks[i])
	}
	c := Challenge(ctx, keys, p)
	p.Shat = response(r, c, s)
	for i := range keys {
		p.Responses[i] = response(masks[i], c, values[i])
	}
	return p, nil
}

func response(mask, c, s *big.Int) *big.Int {
	return new(big.Int).Mod(new(big.Int).Sub(mask, new(big.Int).Mul(c, s)), bn.Order)
}

// Challenge matches Solidity's fixed-width, ordered packed encoding. ctx binds
// the contract, chain, session, roles, tokens, policy, keys, mode and deadlines.
func Challenge(ctx [32]byte, keys []*bn.G1, p *Sharing) *big.Int {
	h := sha256.New()
	h.Write([]byte("PVGSS-SWAP-v1"))
	h.Write(ctx[:])
	for _, group := range [][]*bn.G1{keys, p.C} {
		for _, v := range group {
			h.Write(v.Marshal())
		}
	}
	h.Write(p.Tag.Marshal())
	for _, v := range p.Cp {
		h.Write(v.Marshal())
	}
	h.Write(p.TagCommit.Marshal())
	return new(big.Int).Mod(new(big.Int).SetBytes(h.Sum(nil)), bn.Order)
}

func Verify(root *node.Node, keys []*bn.G1, p *Sharing, ctx [32]byte, dual bool) bool {
	if p == nil || p.Tag == nil || p.TagCommit == nil || p.Shat == nil || len(keys) == 0 || len(p.C) != len(keys) || len(p.Cp) != len(keys) || len(p.Responses) != len(keys) {
		return false
	}
	if p.Shat.Sign() < 0 || p.Shat.Cmp(bn.Order) >= 0 {
		return false
	}
	c := Challenge(ctx, keys, p)
	for i := range keys {
		if p.Responses[i] == nil || p.Responses[i].Sign() < 0 || p.Responses[i].Cmp(bn.Order) >= 0 {
			return false
		}
		want := new(bn.G1).Add(new(bn.G1).ScalarMult(p.C[i], c), new(bn.G1).ScalarMult(keys[i], p.Responses[i]))
		if !bytes.Equal(want.Marshal(), p.Cp[i].Marshal()) {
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
	g := new(bn.G1).ScalarBaseMult(big.NewInt(1))
	gt := new(bn.G2).ScalarBaseMult(big.NewInt(1))
	return bn.PairingCheck([]*bn.G1{g, new(bn.G1).Neg(new(bn.G1).ScalarBaseMult(c)), new(bn.G1).Neg(new(bn.G1).ScalarBaseMult(p.Shat))}, []*bn.G2{p.TagCommit, p.Tag, gt})
}

func DualSeed(ctx [32]byte, keys []*bn.G1, p *Sharing) [32]byte {
	c := Challenge(ctx, keys, p)
	data := append([]byte("PVGSS-SWAP-DUAL-v1"), ctx[:]...)
	data = append(data, c.FillBytes(make([]byte, 32))...)
	data = append(data, p.Shat.FillBytes(make([]byte, 32))...)
	for _, v := range p.Responses {
		data = append(data, v.FillBytes(make([]byte, 32))...)
	}
	return sha256.Sum256(data)
}

func VerifyRelease(s *bn.G1, tag *bn.G2) bool {
	if s == nil || tag == nil {
		return false
	}
	return bn.PairingCheck([]*bn.G1{s, new(bn.G1).Neg(new(bn.G1).ScalarBaseMult(big.NewInt(1)))}, []*bn.G2{new(bn.G2).ScalarBaseMult(big.NewInt(1)), tag})
}

func OpeningChallenge(ctx [32]byte, index int, c, pk, k, a, b *bn.G1) *big.Int {
	h := sha256.New()
	h.Write([]byte("PVGSS-SWAP-OPEN-v1"))
	h.Write(ctx[:])
	h.Write(big.NewInt(int64(index)).FillBytes(make([]byte, 32)))
	for _, p := range []*bn.G1{new(bn.G1).ScalarBaseMult(big.NewInt(1)), k, pk, c, a, b} {
		h.Write(p.Marshal())
	}
	return new(big.Int).Mod(new(big.Int).SetBytes(h.Sum(nil)), bn.Order)
}

// Open binds the original DLEQ relation to the missing owner's context and row.
func Open(c *bn.G1, sk *big.Int, ctx [32]byte, index int) (*bn.G1, *dleq.DLEQProof, error) {
	inv := new(big.Int).ModInverse(sk, bn.Order)
	if inv == nil {
		return nil, nil, fmt.Errorf("invalid key")
	}
	k := new(bn.G1).ScalarMult(c, inv)
	pk := new(bn.G1).ScalarBaseMult(sk)
	r, err := rand.Int(rand.Reader, bn.Order)
	if err != nil {
		return nil, nil, err
	}
	a := new(bn.G1).ScalarBaseMult(r)
	b := new(bn.G1).ScalarMult(k, r)
	challenge := OpeningChallenge(ctx, index, c, pk, k, a, b)
	z := new(big.Int).Mod(new(big.Int).Add(r, new(big.Int).Mul(challenge, sk)), bn.Order)
	return k, &dleq.DLEQProof{C1: a, C2: b, Challenge: challenge, Response: z}, nil
}
