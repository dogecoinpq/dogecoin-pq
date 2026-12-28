package address

import (
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/dogecoinpq/dogecoin-pq/pkg/pqc"
)

type p2pqhVectorFile struct {
	Schema     string `json:"schema"`
	HashDomain string `json:"hash_domain"`
	Valid      []struct {
		Name          string `json:"name"`
		Network       string `json:"network"`
		Version       byte   `json:"version"`
		AlgID         byte   `json:"alg_id"`
		AlgName       string `json:"alg_name"`
		PubKeyHex     string `json:"pubkey_hex"`
		PubKeyHashHex string `json:"pubkey_hash_hex"`
		Address       string `json:"address"`
	} `json:"valid"`
	Invalid []struct {
		Name    string `json:"name"`
		Address string `json:"address"`
		Reason  string `json:"reason"`
	} `json:"invalid"`
}

func TestP2PQHCrossLanguageVectors(t *testing.T) {
	path := filepath.Join("..", "..", "vectors", "p2pqh_v1.json")
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read vectors %s: %v", path, err)
	}
	var vf p2pqhVectorFile
	if err := json.Unmarshal(raw, &vf); err != nil {
		t.Fatalf("unmarshal vectors: %v", err)
	}
	if vf.HashDomain != HashDomain {
		t.Fatalf("hash_domain = %q, want %q", vf.HashDomain, HashDomain)
	}
	if len(vf.Valid) == 0 || len(vf.Invalid) == 0 {
		t.Fatal("expected non-empty valid and invalid test vectors")
	}

	for _, tc := range vf.Valid {
		t.Run("valid/"+tc.Name, func(t *testing.T) {
			pub, err := hex.DecodeString(tc.PubKeyHex)
			if err != nil {
				t.Fatalf("decode pubkey_hex: %v", err)
			}
			gotAddr, err := EncodeP2PQH(Network(tc.Network), pqc.AlgorithmID(tc.AlgID), pub)
			if err != nil {
				t.Fatalf("EncodeP2PQH: %v", err)
			}
			if gotAddr != tc.Address {
				t.Fatalf("EncodeP2PQH = %q, want %q", gotAddr, tc.Address)
			}
			dec, err := DecodeP2PQH(tc.Address)
			if err != nil {
				t.Fatalf("DecodeP2PQH: %v", err)
			}
			if dec.Network != Network(tc.Network) || dec.Version != tc.Version || dec.Algorithm != pqc.AlgorithmID(tc.AlgID) {
				t.Fatalf("decoded metadata mismatch: %+v", dec)
			}
			if hex.EncodeToString(dec.PubKeyHash[:]) != tc.PubKeyHashHex {
				t.Fatalf("pubkey_hash = %x, want %s", dec.PubKeyHash, tc.PubKeyHashHex)
			}
			if !dec.MatchesPublicKey(pub) {
				t.Fatal("MatchesPublicKey returned false")
			}
		})
	}

	for _, tc := range vf.Invalid {
		t.Run("invalid/"+tc.Name, func(t *testing.T) {
			if dec, err := DecodeP2PQH(tc.Address); err == nil {
				t.Fatalf("expected error (%s) for %q, got %+v", tc.Reason, tc.Address, dec)
			}
		})
	}
}
