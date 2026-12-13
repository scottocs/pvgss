package main

import (
	"crypto/rand"
	"encoding/csv"
	"flag"
	"fmt"
	"math/big"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	bls "pvgss/crypto/bls12381"
	"pvgss/crypto/dleq"
	lssspvgss "pvgss/crypto/lssspvgss"
	"pvgss/crypto/node"
	ssspvgss "pvgss/crypto/ssspvgss"
)

var (
	compareMashhadi bool
	sinkBool        bool
	sinkG1          *bls.G1
	sinkG1s         []*bls.G1
	sinkProof       any
)

type benchCase struct {
	figure    string
	scheme    string
	operation string
	n         int
	fn        func(*testing.B)
}

func main() {
	testing.Init()
	flag.BoolVar(&compareMashhadi, "compare-mashhadi", false, "include the Type-3 port of Mashhadi under a common Q2 policy")
	outPath := flag.String("out", "results/bls12-381/pvgss/bench_pvgss_comparison.csv", "CSV output path")
	nValues := flag.String("n", "4,8,16,32,64,128,256,512", "comma-separated watcher counts")
	repeats := flag.Int("repeat", 3, "benchmark repeats per data point")
	figures := flag.String("figures", "3,4,5,6", "comma-separated figure ids to run")
	flag.Parse()

	ns, err := parseInts(*nValues)
	must(err)
	if *repeats < 1 {
		panic("repeat must be positive")
	}
	figureSet := parseSet(*figures)
	for _, n := range ns {
		if n < 1 {
			panic("n must be positive")
		}
	}

	must(os.MkdirAll(filepath.Dir(*outPath), 0o755))
	f, err := os.Create(*outPath)
	must(err)
	defer f.Close()

	w := csv.NewWriter(f)
	defer w.Flush()
	must(w.Write([]string{"figure", "scheme", "n", "operation", "run", "iterations", "ns_per_op", "ms_per_op", "allocs_per_op", "t", "curve"}))

	for _, n := range ns {
		fmt.Printf("Preparing n=%d, t=%d\n", n, benchmarkThreshold(n))
		cases := makeBenchCases(n)
		if compareMashhadi {
			cases = append(cases, makeMashhadiBenches(n)...)
		}
		for _, bc := range cases {
			if !figureSet[bc.figure] {
				continue
			}
			// Populate only reusable public-policy caches before timing. No
			// transcript-dependent commitment products are cached by Mashhadi.
			if compareMashhadi {
				bc.fn(&testing.B{N: 1})
			}
			for run := 1; run <= *repeats; run++ {
				res := testing.Benchmark(bc.fn)
				must(w.Write([]string{
					bc.figure,
					bc.scheme,
					strconv.Itoa(bc.n),
					bc.operation,
					strconv.Itoa(run),
					strconv.Itoa(res.N),
					strconv.FormatInt(res.NsPerOp(), 10),
					strconv.FormatFloat(float64(res.NsPerOp())/1e6, 'f', 6, 64),
					strconv.FormatInt(res.AllocsPerOp(), 10),
					strconv.Itoa(benchmarkThreshold(bc.n)),
					"BLS12-381",
				}))
				w.Flush()
				must(w.Error())
				fmt.Printf("n=%d t=%d %s %s run=%d: %.3f ms\n", n, benchmarkThreshold(n), bc.scheme, bc.operation, run, float64(res.NsPerOp())/1e6)
			}
		}
	}
}

func benchmarkThreshold(n int) int {
	if compareMashhadi {
		return (n + 1) / 2
	}
	return n/2 + 1
}

func parseSet(raw string) map[string]bool {
	parts := strings.Split(raw, ",")
	out := make(map[string]bool, len(parts))
	for _, part := range parts {
		part = strings.TrimSpace(part)
		if part != "" {
			out[part] = true
		}
	}
	return out
}

func makeBenchCases(n int) []benchCase {
	return []benchCase{
		makeLSSSShareBench(n),
		makeSSSShareBench(n),
		makeLSSSVerifyExactBench(n),
		makeSSSVerifyExactBench(n),
		makeLSSSVerifyDualBench(n),
		makeSSSVerifyDualBench(n),
		makeLSSSKeyVrfBench(n),
		makeSSSKeyVrfBench(n),
		makeLSSSReconBench(n),
		makeSSSReconBench(n),
	}
}

func makeLSSSShareBench(n int) benchCase {
	root, _, _ := dexAccessTree(n, benchmarkThreshold(n))
	_, pk := lsssKeys(n + 2)
	secret := randomScalar()
	return benchCase{"3", "LSSS-based", "PVGSSShare", n, func(b *testing.B) {
		b.ReportAllocs()
		for i := 0; i < b.N; i++ {
			c, proof, err := lssspvgss.PVGSSShare(secret, root, pk)
			if err != nil {
				panic(err)
			}
			sinkG1s = c
			sinkProof = proof
		}
	}}
}

func makeSSSShareBench(n int) benchCase {
	root, _, _ := dexAccessTree(n, benchmarkThreshold(n))
	_, pk := sssKeys(n + 2)
	secret := randomScalar()
	return benchCase{"3", "Shamir SS-based", "PVGSSShare", n, func(b *testing.B) {
		b.ReportAllocs()
		for i := 0; i < b.N; i++ {
			c, proof, err := ssspvgss.PVGSSShare(secret, root, pk)
			if err != nil {
				panic(err)
			}
			sinkG1s = c
			sinkProof = proof
		}
	}}
}

func makeLSSSVerifyExactBench(n int) benchCase {
	root, _, _ := dexAccessTree(n, benchmarkThreshold(n))
	_, pk := lsssKeys(n + 2)
	c, proof, err := lssspvgss.PVGSSShare(randomScalar(), root, pk)
	must(err)
	return benchCase{"4", "LSSS-based with Exact interpolation test", "PVGSSVerify", n, func(b *testing.B) {
		b.ReportAllocs()
		for i := 0; i < b.N; i++ {
			ok, err := lssspvgss.PVGSSVerifyExact(c, proof, root, pk)
			if err != nil || !ok {
				panic(fmt.Errorf("PVGSSVerify failed: %v", err))
			}
			sinkBool = ok
		}
	}}
}

func makeSSSVerifyExactBench(n int) benchCase {
	root, _, _ := dexAccessTree(n, benchmarkThreshold(n))
	_, pk := sssKeys(n + 2)
	c, proof, err := ssspvgss.PVGSSShare(randomScalar(), root, pk)
	must(err)
	return benchCase{"4", "Shamir SS-based with Exact interpolation test", "PVGSSVerify", n, func(b *testing.B) {
		b.ReportAllocs()
		for i := 0; i < b.N; i++ {
			ok, err := ssspvgss.PVGSSVerifyExact(c, proof, root, pk)
			if err != nil || !ok {
				panic(fmt.Errorf("PVGSSVerify failed: %v", err))
			}
			sinkBool = ok
		}
	}}
}

func makeLSSSVerifyDualBench(n int) benchCase {
	root, _, _ := dexAccessTree(n, benchmarkThreshold(n))
	_, pk := lsssKeys(n + 2)
	c, proof, err := lssspvgss.PVGSSShare(randomScalar(), root, pk)
	must(err)
	return benchCase{"4", "LSSS-based with Dual code test", "PVGSSVerify", n, func(b *testing.B) {
		b.ReportAllocs()
		for i := 0; i < b.N; i++ {
			ok, err := lssspvgss.PVGSSVerifyDual(c, proof, root, pk)
			if err != nil || !ok {
				panic(fmt.Errorf("PVGSSVerify failed: %v", err))
			}
			sinkBool = ok
		}
	}}
}

func makeSSSVerifyDualBench(n int) benchCase {
	root, _, _ := dexAccessTree(n, benchmarkThreshold(n))
	_, pk := sssKeys(n + 2)
	c, proof, err := ssspvgss.PVGSSShare(randomScalar(), root, pk)
	must(err)
	return benchCase{"4", "Shamir SS-based with Dual code test", "PVGSSVerify", n, func(b *testing.B) {
		b.ReportAllocs()
		for i := 0; i < b.N; i++ {
			ok, err := ssspvgss.PVGSSVerifyDual(c, proof, root, pk)
			if err != nil || !ok {
				panic(fmt.Errorf("PVGSSVerify failed: %v", err))
			}
			sinkBool = ok
		}
	}}
}

func makeLSSSKeyVrfBench(n int) benchCase {
	root, _, _ := dexAccessTree(n, benchmarkThreshold(n))
	sk, pk := lsssKeys(n + 2)
	c, _, err := lssspvgss.PVGSSShare(randomScalar(), root, pk)
	must(err)
	decShares := make([]*bls.G1, len(c))
	proofs := make([]*dleq.DLEQProof, len(c))
	for i := range c {
		decShares[i], proofs[i], err = lssspvgss.PVGSSPreRecon(c[i], sk[i])
		must(err)
	}
	return benchCase{"5", "LSSS-based", "m*PVGSSKeyVrf", n, func(b *testing.B) {
		b.ReportAllocs()
		for i := 0; i < b.N; i++ {
			for j := range c {
				ok, err := lssspvgss.PVGSSKeyVrf(c[j], decShares[j], pk[j], proofs[j])
				if err != nil || !ok {
					panic(fmt.Errorf("PVGSSKeyVrf failed: %v", err))
				}
				sinkBool = ok
			}
		}
	}}
}

func makeSSSKeyVrfBench(n int) benchCase {
	root, _, _ := dexAccessTree(n, benchmarkThreshold(n))
	sk, pk := sssKeys(n + 2)
	c, _, err := ssspvgss.PVGSSShare(randomScalar(), root, pk)
	must(err)
	decShares := make([]*bls.G1, len(c))
	proofs := make([]*dleq.DLEQProof, len(c))
	for i := range c {
		decShares[i], proofs[i], err = ssspvgss.PVGSSPreRecon(c[i], sk[i])
		must(err)
	}
	return benchCase{"5", "Shamir SS-based", "m*PVGSSKeyVrf", n, func(b *testing.B) {
		b.ReportAllocs()
		for i := 0; i < b.N; i++ {
			for j := range c {
				ok, err := ssspvgss.PVGSSKeyVrf(c[j], decShares[j], pk[j], proofs[j])
				if err != nil || !ok {
					panic(fmt.Errorf("PVGSSKeyVrf failed: %v", err))
				}
				sinkBool = ok
			}
		}
	}}
}

func makeLSSSReconBench(n int) benchCase {
	root, _, _ := dexAccessTree(n, benchmarkThreshold(n))
	t := benchmarkThreshold(n)
	sk, pk := lsssKeys(n + 2)
	c, _, err := lssspvgss.PVGSSShare(randomScalar(), root, pk)
	must(err)
	q := make([]*bls.G1, 1+t)
	indices := make([]int, 1+t)
	q[0], _, err = lssspvgss.PVGSSPreRecon(c[0], sk[0])
	must(err)
	indices[0] = 0
	for i := 1; i < 1+t; i++ {
		q[i], _, err = lssspvgss.PVGSSPreRecon(c[i+1], sk[i+1])
		must(err)
		indices[i] = i + 1
	}
	var weights []*big.Int
	if compareMashhadi {
		weights = recoveryWeights(t)
	} else {
		weights, err = lssspvgss.PrepareReconWeights(root, indices)
		must(err)
	}
	return benchCase{"6", "LSSS-based", "PVGSSRecon", n, func(b *testing.B) {
		b.ReportAllocs()
		for i := 0; i < b.N; i++ {
			s, err := lssspvgss.PVGSSReconWithWeights(q, indices, weights)
			if err != nil {
				panic(err)
			}
			sinkG1 = s
		}
	}}
}

func makeSSSReconBench(n int) benchCase {
	root, _, _ := dexAccessTree(n, benchmarkThreshold(n))
	t := benchmarkThreshold(n)
	sk, pk := sssKeys(n + 2)
	c, _, err := ssspvgss.PVGSSShare(randomScalar(), root, pk)
	must(err)
	q := make([]*bls.G1, 1+t)
	q[0], _, err = ssspvgss.PVGSSPreRecon(c[0], sk[0])
	must(err)
	for i := 0; i < t; i++ {
		q[i+1], _, err = ssspvgss.PVGSSPreRecon(c[i+2], sk[i+2])
		must(err)
	}
	weights := recoveryWeights(t)
	return benchCase{"6", "Shamir SS-based", "PVGSSRecon", n, func(b *testing.B) {
		b.ReportAllocs()
		for i := 0; i < b.N; i++ {
			s, err := ssspvgss.PVGSSReconWithWeights(q, weights)
			if err != nil {
				panic(err)
			}
			sinkG1 = s
		}
	}}
}

func lsssKeys(num int) ([]*big.Int, []*bls.G1) {
	sk := make([]*big.Int, num)
	pk := make([]*bls.G1, num)
	for i := 0; i < num; i++ {
		sk[i], pk[i] = lssspvgss.PVGSSSetup()
	}
	return sk, pk
}

func sssKeys(num int) ([]*big.Int, []*bls.G1) {
	sk := make([]*big.Int, num)
	pk := make([]*bls.G1, num)
	for i := 0; i < num; i++ {
		sk[i], pk[i] = ssspvgss.PVGSSSetup()
	}
	return sk, pk
}

func dexAccessTree(n, t int) (*node.Node, *node.Node, *node.Node) {
	root := node.NewNode(false, 3, 2, big.NewInt(0))
	a := node.NewNode(true, 0, 1, big.NewInt(1))
	b := node.NewNode(true, 0, 1, big.NewInt(2))
	x := node.NewNode(false, n, t, big.NewInt(3))
	root.Children = []*node.Node{a, b, x}
	x.Children = make([]*node.Node, n)
	for i := 0; i < n; i++ {
		x.Children[i] = node.NewNode(true, 0, 1, big.NewInt(int64(i+1)))
	}
	return root, a, b
}

func randomScalar() *big.Int {
	s, err := rand.Int(rand.Reader, bls.Order)
	must(err)
	return s
}

func parseInts(raw string) ([]int, error) {
	parts := strings.Split(raw, ",")
	out := make([]int, 0, len(parts))
	for _, part := range parts {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		n, err := strconv.Atoi(part)
		if err != nil {
			return nil, err
		}
		out = append(out, n)
	}
	return out, nil
}

func must(err error) {
	if err != nil {
		panic(err)
	}
}
