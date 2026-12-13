package transcript

import (
	"crypto/sha256"
	"hash"
	"math/big"

	bls "pvgss/crypto/bls12381"
	"pvgss/crypto/node"
)

const sharingDomain = "PVGSS-SHARE-BLS12-381-v1"
const dualTestDomain = "PVGSS-DUAL-BLS12-381-v1"

// SharingChallenge hashes the complete public statement in a canonical order.
func SharingChallenge(root *node.Node, publicKeys, ciphertexts, commitments []*bls.G1) *big.Int {
	h := sha256.New()
	_, _ = h.Write([]byte(sharingDomain))
	writeNode(h, root)
	writePoints(h, publicKeys)
	writePoints(h, ciphertexts)
	writePoints(h, commitments)
	out := new(big.Int).SetBytes(h.Sum(nil))
	return out.Mod(out, bls.Order)
}

// DualTestSeed deterministically samples the dual-code check in the random-oracle model.
func DualTestSeed(root *node.Node, shares []*big.Int, publicKeys, ciphertexts, commitments []*bls.G1) []byte {
	h := sha256.New()
	_, _ = h.Write([]byte(dualTestDomain))
	writeNode(h, root)
	for _, share := range shares {
		writeUint256(h, share)
	}
	writePoints(h, publicKeys)
	writePoints(h, ciphertexts)
	writePoints(h, commitments)
	return h.Sum(nil)
}

func writeNode(h hash.Hash, n *node.Node) {
	if n.IsLeaf {
		_, _ = h.Write([]byte{1})
	} else {
		_, _ = h.Write([]byte{0})
	}
	writeUint256(h, big.NewInt(int64(n.ChildrenNum)))
	writeUint256(h, big.NewInt(int64(n.T)))
	for _, child := range n.Children {
		writeNode(h, child)
	}
}

func writePoints(h hash.Hash, points []*bls.G1) {
	for _, point := range points {
		_, _ = h.Write(point.Marshal())
	}
}

func writeUint256(h hash.Hash, value *big.Int) {
	var encoded [32]byte
	if value != nil {
		bytes := value.Bytes()
		if len(bytes) > len(encoded) {
			bytes = bytes[len(bytes)-len(encoded):]
		}
		copy(encoded[len(encoded)-len(bytes):], bytes)
	}
	_, _ = h.Write(encoded[:])
}
