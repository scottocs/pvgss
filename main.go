// Run a self-contained sharing, opening, and reconstruction example.
package main

import (
	"bytes"
	"crypto/rand"
	"fmt"
	"math/big"

	bn "pvgss/bn128"
	"pvgss/crypto/lssspvgss"
	"pvgss/crypto/lssspvgss/lsss"
	"pvgss/crypto/node"
	"pvgss/crypto/ssspvgss"
)

func main() {
	demo("LSSS", lssspvgss.PVGSSShare, lssspvgss.PVGSSVerify)
	demo("Shamir", ssspvgss.PVGSSShare, ssspvgss.PVGSSVerify)
}

func demo[P any](name string,
	share func(*big.Int, *node.Node, []*bn.G1) ([]*bn.G1, *P, error),
	verify func([]*bn.G1, *P, *node.Node, []*bn.G1) (bool, error),
) {
	// B and two of three watchers form an authorized recovery set.
	root := node.NewNode(false, 2, 2, big.NewInt(0))
	watchers := node.NewNode(false, 3, 2, big.NewInt(2))
	root.Children = []*node.Node{node.NewNode(true, 0, 1, big.NewInt(1)), watchers}
	for i := 1; i <= 3; i++ {
		watchers.Children = append(watchers.Children, node.NewNode(true, 0, 1, big.NewInt(int64(i))))
	}
	sk, pk := make([]*big.Int, 4), make([]*bn.G1, 4)
	for i := range sk {
		sk[i], pk[i] = ssspvgss.PVGSSSetup()
	}
	secret, err := rand.Int(rand.Reader, bn.Order)
	must(err)
	ciphertexts, proof, err := share(secret, root, pk)
	must(err)
	valid, err := verify(ciphertexts, proof, root, pk)
	must(err)
	if !valid {
		panic("sharing verification failed")
	}
	indices := []int{0, 1, 2}
	opened := make([]*bn.G1, len(indices))
	for i, index := range indices {
		value, proof, err := ssspvgss.PVGSSPreRecon(ciphertexts[index], sk[index])
		must(err)
		valid, err := ssspvgss.PVGSSKeyVrf(ciphertexts[index], value, pk[index], proof)
		must(err)
		if !valid {
			panic("opening verification failed")
		}
		opened[i] = value
	}
	recovered, err := lsss.GrpRecon(root, opened, indices)
	must(err)
	if !bytes.Equal(recovered.Marshal(), new(bn.G1).ScalarBaseMult(secret).Marshal()) {
		panic("reconstruction failed")
	}
	fmt.Printf("%s: sharing, openings, and reconstruction verified\n", name)
}

func must(err error) {
	if err != nil {
		panic(err)
	}
}
