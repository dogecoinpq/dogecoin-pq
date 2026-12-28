package migration

import (
	"encoding/hex"
	"errors"
	"math"
	"strings"
	"testing"

	"github.com/dogecoinpq/dogecoin-pq/pkg/address"
	"github.com/dogecoinpq/dogecoin-pq/pkg/pqc"
)

func TestCommitRevealMigrationLifecycle(t *testing.T) {
	for _, alg := range []pqc.AlgorithmID{pqc.AlgHybridSecp256k1MLDSA44, pqc.AlgMLDSA44} {
		kp, err := pqc.GenerateKey(alg)
		if err != nil {
			t.Fatalf("GenerateKey(0x%02x): %v", byte(alg), err)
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

		// Reveal at commitHeight + 6 must succeed (including uppercase hex normalization)
		proof, err := BuildReveal(intent, kp, 6500000, 6500006)
		if err != nil {
			t.Fatalf("BuildReveal: %v", err)
		}
		if err := VerifyReveal(strings.ToUpper(commit.HashHex), proof); err != nil {
			t.Fatalf("VerifyReveal valid proof failed: %v", err)
		}

		// Quantum attacker substituting destination address must fail commitment check
		attackerKP, _ := pqc.GenerateKey(alg)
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
}

func TestLegacyAddressValidationAndNetworkMismatch(t *testing.T) {
	kp, err := pqc.GenerateKey(pqc.AlgMLDSA44)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	mainnetDest, _ := address.EncodeP2PQH(address.Mainnet, kp.Algorithm, kp.PublicKey)
	testnetDest, _ := address.EncodeP2PQH(address.Testnet, kp.Algorithm, kp.PublicKey)
	saltHex := strings.Repeat("ab", 32)
	txid := strings.Repeat("11", 32)

	// Corrupted Base58Check checksum must fail
	if _, err := BuildCommitment(Intent{
		LegacyAddress: "DDogepartyxxxxxxxxxxxxxxxxxxw1dfzs",
		DestPQAddress: mainnetDest,
		UTXO:          UTXORef{TxID: txid, Vout: 0},
		SaltHex:       saltHex,
	}); !errors.Is(err, ErrInvalidLegacyAddr) {
		t.Fatalf("corrupted checksum err = %v, want ErrInvalidLegacyAddr", err)
	}

	// Mainnet legacy address targeting testnet tdq1... must fail
	if _, err := BuildCommitment(Intent{
		LegacyAddress: "DDogepartyxxxxxxxxxxxxxxxxxxw1dfzr",
		DestPQAddress: testnetDest,
		UTXO:          UTXORef{TxID: txid, Vout: 0},
		SaltHex:       saltHex,
	}); !errors.Is(err, ErrNetworkMismatch) {
		t.Fatalf("network mismatch err = %v, want ErrNetworkMismatch", err)
	}
}

func TestCommitDepthBounds(t *testing.T) {
	for _, pair := range [][2]int64{{0, 6}, {1, 6}, {1, -1}, {math.MaxInt64 - 1, math.MaxInt64}, {math.MaxInt64, math.MinInt64}} {
		proof := &RevealProof{CommitHeight: pair[0], RevealHeight: pair[1]}
		if err := VerifyReveal("", proof); !errors.Is(err, ErrCommitNotMature) {
			t.Fatalf("heights %v: %v", pair, err)
		}
	}
}
