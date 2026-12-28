package main

import (
	"encoding/hex"
	"encoding/json"
	"math"
	"os"
	"path/filepath"
	"testing"

	"github.com/dogecoinpq/dogecoin-pq/pkg/address"
	"github.com/dogecoinpq/dogecoin-pq/pkg/migration"
	"github.com/dogecoinpq/dogecoin-pq/pkg/pqc"
)

func TestParseVoutUint32RejectsOverflow(t *testing.T) {
	if got, err := parseVoutUint32(0); err != nil || got != 0 {
		t.Fatalf("parseVoutUint32(0) = (%d, %v), want (0, nil)", got, err)
	}
	if got, err := parseVoutUint32(math.MaxUint32); err != nil || got != math.MaxUint32 {
		t.Fatalf("parseVoutUint32(MaxUint32) = (%d, %v), want (MaxUint32, nil)", got, err)
	}
	if _, err := parseVoutUint32(uint64(math.MaxUint32) + 1); err == nil {
		t.Fatal("expected error for vout > math.MaxUint32")
	}
}

func TestRunMigrateVerifyLabelsOfflineScope(t *testing.T) {
	kp, err := pqc.GenerateKey(pqc.AlgMLDSA44)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	dest, err := address.EncodeP2PQH(address.Mainnet, kp.Algorithm, kp.PublicKey)
	if err != nil {
		t.Fatalf("EncodeP2PQH: %v", err)
	}
	salt, err := migration.NewSalt()
	if err != nil {
		t.Fatalf("NewSalt: %v", err)
	}
	intent := migration.Intent{
		LegacyAddress: "DDogepartyxxxxxxxxxxxxxxxxxxw1dfzr",
		DestPQAddress: dest,
		UTXO: migration.UTXORef{
			TxID: "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
			Vout: 0,
		},
		SaltHex: hex.EncodeToString(salt),
	}
	commit, err := migration.BuildCommitment(intent)
	if err != nil {
		t.Fatalf("BuildCommitment: %v", err)
	}
	proof, err := migration.BuildReveal(intent, kp, 6500000, 6500006)
	if err != nil {
		t.Fatalf("BuildReveal: %v", err)
	}
	raw, err := json.Marshal(proof)
	if err != nil {
		t.Fatalf("Marshal proof: %v", err)
	}
	proofPath := filepath.Join(t.TempDir(), "reveal.json")
	if err := os.WriteFile(proofPath, raw, 0o600); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}

	out, err := runMigrateVerify(commit.HashHex, proofPath)
	if err != nil {
		t.Fatalf("runMigrateVerify: %v", err)
	}
	if out["offline_proof_valid"] != true || out["chain_state_checked"] != false || out["legacy_spend_checked"] != false {
		t.Fatalf("unexpected offline scope labels: %+v", out)
	}
}
