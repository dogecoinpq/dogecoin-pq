package address

import (
	"strings"
	"testing"

	"github.com/dogecoinpq/dogecoin-pq/pkg/pqc"
)

func TestEncodeDecodeP2PQH(t *testing.T) {
	for _, alg := range pqc.Supported() {
		kp, err := pqc.GenerateKey(alg)
		if err != nil {
			t.Fatalf("GenerateKey(0x%02x): %v", byte(alg), err)
		}
		for _, net := range []Network{Mainnet, Testnet, Regtest} {
			addr, err := EncodeP2PQH(net, alg, kp.PublicKey)
			if err != nil {
				t.Fatalf("EncodeP2PQH: %v", err)
			}
			if !strings.HasPrefix(addr, string(net)+"1") {
				t.Fatalf("addr %q missing expected prefix %q", addr, string(net)+"1")
			}
			dec, err := DecodeP2PQH(addr)
			if err != nil {
				t.Fatalf("DecodeP2PQH(%q): %v", addr, err)
			}
			if dec.Network != net || dec.Algorithm != alg || dec.Version != Version0 {
				t.Fatalf("decoded mismatch: %+v", dec)
			}
			if !dec.MatchesPublicKey(kp.PublicKey) {
				t.Fatal("MatchesPublicKey returned false for valid key")
			}

			// Corrupt 1 character and verify checksum rejects it
			bad := []byte(addr)
			if bad[len(bad)-1] == 'q' {
				bad[len(bad)-1] = 'p'
			} else {
				bad[len(bad)-1] = 'q'
			}
			if _, err := DecodeP2PQH(string(bad)); err == nil {
				t.Fatalf("expected checksum error for mutated address %q", string(bad))
			}

			// EncodeP2PQHHash must match EncodeP2PQH byte-for-byte.
			hashAddr, err := EncodeP2PQHHash(net, alg, dec.PubKeyHash)
			if err != nil {
				t.Fatalf("EncodeP2PQHHash: %v", err)
			}
			if hashAddr != addr {
				t.Fatalf("EncodeP2PQHHash=%q != EncodeP2PQH=%q", hashAddr, addr)
			}
		}
	}
}

func TestMatchesPublicKeyChecksMetadata(t *testing.T) {
	short := []byte{1}
	h, err := PubKeyHash(pqc.AlgMLDSA44, short)
	if err != nil {
		t.Fatal(err)
	}
	d := Decoded{Network: Regtest, Algorithm: pqc.AlgMLDSA44, PubKeyHash: h}
	if d.MatchesPublicKey(short) {
		t.Fatal("accepted invalid public key size")
	}
	d.Version = 1
	if d.MatchesPublicKey(short) {
		t.Fatal("accepted non-P2PQH version")
	}
	if _, err := DecodeP2PQH("mipcBbFg9gMiCh81Kj8tqqdgoZub1ZJRfn"); err == nil {
		t.Fatal("accepted legacy address as P2PQH")
	}
}
