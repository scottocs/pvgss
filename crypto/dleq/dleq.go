package dleq

import (
	"crypto/rand"
	"crypto/sha256"
	"math/big"

	bls "pvgss/crypto/bls12381"
)

// DLEQProof represents a discrete logarithm equivalence proof
type DLEQProof struct {
	C1        *bls.G1  // Commitment 1: g1 * r
	C2        *bls.G1  // Commitment 2: g1 * r
	Challenge *big.Int // Challenge value: hash(powers.G1, powers.G2, c1, c2)
	Response  *big.Int // Response value: r + challenge * secret
}

// Powers represents the power tuple (g1^secret, g1^secret)
type Powers struct {
	G1 *bls.G1
	G2 *bls.G1
}

const dleqDomain = "PVGSS-DLEQ-BLS12-381-v1"

// generateChallenge binds both bases, both public powers, and both commitments.
func generateChallenge(g1 *bls.G1, g2 *bls.G1, power1 *bls.G1, power2 *bls.G1, c1 *bls.G1, c2 *bls.G1) *big.Int {
	combinedBytes := []byte(dleqDomain)

	combinedBytes = append(combinedBytes, g1.Marshal()...)
	combinedBytes = append(combinedBytes, g2.Marshal()...)
	combinedBytes = append(combinedBytes, power1.Marshal()...)
	combinedBytes = append(combinedBytes, power2.Marshal()...)
	combinedBytes = append(combinedBytes, c1.Marshal()...)
	combinedBytes = append(combinedBytes, c2.Marshal()...)

	// Hash the combined bytes
	hash := sha256.Sum256(combinedBytes)

	// Convert hash to big.Int and reduce modulo Order
	hashBigInt := new(big.Int).SetBytes(hash[:])
	hashBigInt.Mod(hashBigInt, bls.Order)

	return hashBigInt
}

// DLEQProve generates a DLEQ proof
// g1: generator of G1 group
// g2: generator of G1 group
// secret: secret value
// powers: power tuple (g1^secret, g1^secret)
func DLEQProve(g1 *bls.G1, g2 *bls.G1, secret *big.Int, powers *Powers) (*DLEQProof, error) {
	// Generate random number r
	r, err := rand.Int(rand.Reader, bls.Order)
	if err != nil {
		return nil, err
	}

	// Calculate commitments
	// c1 = g1 * r
	c1 := new(bls.G1).ScalarMult(g1, r)

	// c2 = g1*r
	c2 := new(bls.G1).ScalarMult(g2, r)

	// Generate challenge value using hash(powers.G1, powers.G2, c1, c2)
	challenge := generateChallenge(g1, g2, powers.G1, powers.G2, c1, c2)

	// Calculate response: response = r + challenge * secret
	response := new(big.Int)
	response.Mul(challenge, secret)
	response.Add(response, r)
	response.Mod(response, bls.Order)

	return &DLEQProof{
		C1:        c1,
		C2:        c2,
		Challenge: challenge,
		Response:  response,
	}, nil
}

// DLEQVerify verifies a DLEQ proof
// g1: generator of G1 group
// g2: generator of G1 group
// powers: power tuple (g1^secret, g1^secret)
// proof: proof to verify
func DLEQVerify(g1 *bls.G1, g2 *bls.G1, powers *Powers, proof *DLEQProof) bool {
	// Generate the challenge value using hash(powers.G1, powers.G2, c1, c2)
	challenge := generateChallenge(g1, g2, powers.G1, powers.G2, proof.C1, proof.C2)
	if proof.Challenge == nil || proof.Challenge.Cmp(challenge) != 0 {
		return false
	}

	// Verify: g1^response == c1 + powers.G1^challenge
	// i.e.: g1^response == c1 * powers.G1^challenge

	// Calculate g1^response
	g1Response := new(bls.G1).ScalarMult(g1, proof.Response)

	// Calculate powers.G1^challenge
	powersG1Challenge := new(bls.G1).ScalarMult(powers.G1, challenge)

	// Calculate c1 + powers.G1^challenge
	leftSide := new(bls.G1).Add(proof.C1, powersG1Challenge)

	// Verify first equation
	if !g1Response.Equal(leftSide) {
		return false
	}

	// Verify: g1*response == c2 * powers.G2^challenge
	// i.e.: g1*response == c2 * powers.G2^challenge

	// Calculate g1*response
	g1Response2 := new(bls.G1).ScalarMult(g2, proof.Response)

	// Calculate powers.G2^challenge
	powersG2Challenge := new(bls.G1).ScalarMult(powers.G2, challenge)

	// Calculate c2 * powers.G2^challenge
	rightSide := new(bls.G1).Add(proof.C2, powersG2Challenge)

	// Verify second equation
	return g1Response2.Equal(rightSide)
}
