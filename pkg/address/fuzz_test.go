package address

import (
	"strings"
	"testing"

	"github.com/dogecoinpq/dogecoin-pq/pkg/pqc"
)

func FuzzDecodeP2PQH(f *testing.F) {
	var h [32]byte
	for i := range h {
		h[i] = byte(i + 1)
	}
	for _, net := range []Network{Mainnet, Testnet, Regtest} {
		for _, alg := range []pqc.AlgorithmID{
			pqc.AlgMLDSA44,
			pqc.AlgMLDSA65,
			pqc.AlgSLHDSASHA2128s,
			pqc.AlgHybridSecp256k1MLDSA44,
		} {
			if addr, err := EncodeP2PQHHash(net, alg, h); err == nil {
				f.Add(addr)
				f.Add(strings.ToUpper(addr))
			}
		}
	}
	f.Add("")
	f.Add("dq1qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqq")
	f.Add("bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4")

	f.Fuzz(func(t *testing.T, addr string) {
		if len(addr) > 256 {
			return
		}
		dec, err := DecodeP2PQH(addr)
		if err != nil {
			return
		}
		// Canonical round-trip invariant: valid addresses re-encode to lowercase addr.
		reencoded, err := EncodeP2PQHHash(dec.Network, dec.Algorithm, dec.PubKeyHash)
		if err != nil {
			t.Fatalf("EncodeP2PQHHash failed for decoded address %q: %v", addr, err)
		}
		if reencoded != strings.ToLower(addr) {
			t.Fatalf("non-canonical address accepted: got %q, re-encoded %q", addr, reencoded)
		}
		if dec.Version != Version0 {
			t.Fatalf("unexpected decoded version 0x%02x", dec.Version)
		}
		if _, err := pqc.SpecOf(dec.Algorithm); err != nil {
			t.Fatalf("decoded unsupported algorithm 0x%02x: %v", dec.Algorithm, err)
		}
	})
}
