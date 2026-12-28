package migration

import (
	"encoding/hex"
	"errors"
	"testing"

	"github.com/dogecoinpq/dogecoin-pq/pkg/address"
	"github.com/dogecoinpq/dogecoin-pq/pkg/pqc"
)

func TestCommitRevealMigrationLifecycle(t *testing.T) {
	kp, err := pqc.GenerateKey(pqc.AlgMLDSA44)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	destAddr, err := address.EncodeP2PQH(address.Mainnet, kp.Algorithm, kp.PublicKey)
	if err != nil {
		t.Fatalf("EncodeP2PQH: %v", err)
	}
	salt, err := NewSalt()
	if err != nil {
		t.Fatalf("NewSalt: %v", err)
	}
	intent := Intent{
		LegacyAddress: "DDogepartyxxxxxxxxxxxxxxxxxxw1dfzr",
		DestPQAddress: destAddr,
		UTXO: UTXORef{
			TxID: "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
			Vout: 0,
		},
		SaltHex: hex.EncodeToString(salt),
	}

	commit, err := BuildCommitment(intent)
	if err != nil {
		t.Fatalf("BuildCommitment: %v", err)
	}
	if len(commit.OpReturnHex) != 72 { // 36 bytes = 72 hex chars
		t.Fatalf("op_return payload len = %d hex chars, want 72", len(commit.OpReturnHex))
	}

	// Reveal before MinCommitConfirmations must be rejected
	earlyProof, err := BuildReveal(intent, kp, 6500000, 6500003)
	if err != nil {
		t.Fatalf("BuildReveal early: %v", err)
	}
	if err := VerifyReveal(commit.HashHex, earlyProof); !errors.Is(err, ErrCommitNotMature) {
		t.Fatalf("early reveal err = %v, want ErrCommitNotMature", err)
	}

	// Reveal at commitHeight + 6 must succeed
	proof, err := BuildReveal(intent, kp, 6500000, 6500006)
	if err != nil {
		t.Fatalf("BuildReveal: %v", err)
	}
	if err := VerifyReveal(commit.HashHex, proof); err != nil {
		t.Fatalf("VerifyReveal valid proof failed: %v", err)
	}

	// Quantum attacker substituting destination address must fail commitment check
	attackerKP, _ := pqc.GenerateKey(pqc.AlgMLDSA44)
	attackerAddr, _ := address.EncodeP2PQH(address.Mainnet, attackerKP.Algorithm, attackerKP.PublicKey)
	hijackIntent := intent
	hijackIntent.DestPQAddress = attackerAddr
	hijackProof, err := BuildReveal(hijackIntent, attackerKP, 6500000, 6500006)
	if err != nil {
		t.Fatalf("BuildReveal hijack: %v", err)
	}
	if err := VerifyReveal(commit.HashHex, hijackProof); !errors.Is(err, ErrCommitMismatch) {
		t.Fatalf("hijack err = %v, want ErrCommitMismatch", err)
	}
}
