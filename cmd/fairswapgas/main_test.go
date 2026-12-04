package main

import (
	"flag"
	"os"
	"testing"
)

var testRPC = flag.String("fairswap-rpc", "", "local application integration test endpoint")

func TestApplicationPaths(t *testing.T) {
	endpoint := *testRPC
	if endpoint == "" {
		endpoint = os.Getenv("PVGSS_FAIRSWAP_TEST_RPC")
	}
	if endpoint == "" {
		t.Skip("set PVGSS_FAIRSWAP_TEST_RPC to a local Ganache endpoint")
	}
	r := newRunner(endpoint, 5)
	defer r.rpc.Close()
	for mode := uint8(0); mode < 4; mode++ {
		r.runCase(3, 2, mode, true)
	}
}
