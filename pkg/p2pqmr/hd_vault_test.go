package p2pqmr

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"testing"

	"github.com/dogecoinpq/dogecoin-pq/pkg/address"
	"github.com/dogecoinpq/dogecoin-pq/pkg/hd"
	"github.com/dogecoinpq/dogecoin-pq/pkg/pqc"
)

// TestDeterministicHDVaultRecovery proves end-to-end interoperability between
// DIP-PQ-0005 deterministic key derivation (pkg/hd) and DIP-PQ-0004 dual-assumption
// P2PQMR vaults (Hybrid 0x11 daily path + SLH-DSA-SHA2-128s emergency branch).
func TestDeterministicHDVaultRecovery(t *testing.T) {
	// 64-byte synthetic test seed (never used with real funds).
	seed := bytes.Repeat([]byte{0x42, 0x19, 0xa5, 0x7c}, 16)
	dailyPath := hd.Path{
		Network:   address.Regtest,
		Algorithm: pqc.AlgHybridSecp256k1MLDSA44,
		Account:   0,
		Change:    hd.ChangeExternal,
		Index:     0,
	}
	emergencyPath := hd.Path{
		Network:   address.Regtest,
		Algorithm: pqc.AlgSLHDSASHA2128s,
		Account:   0,
		Change:    hd.ChangeEmergency,
		Index:     0,
	}
	const emergencyDelay uint32 = 43200

	// Step 1: Provision vault from master seed, then wipe all secret material.
	m1, err := hd.NewMaster(seed)
	if err != nil {
		t.Fatalf("NewMaster(1): %v", err)
	}
	dailyKP1, err := m1.DeriveKeyPair(dailyPath)
	if err != nil {
		t.Fatalf("DeriveKeyPair daily: %v", err)
	}
	emergKP1, err := m1.DeriveKeyPair(emergencyPath)
	if err != nil {
		t.Fatalf("DeriveKeyPair emergency: %v", err)
	}
	leafDaily1, err := NewKeyLeaf(dailyKP1.Algorithm, dailyKP1.PublicKey, 0)
	if err != nil {
		t.Fatalf("NewKeyLeaf daily: %v", err)
	}
	leafEmerg1, err := NewKeyLeaf(emergKP1.Algorithm, emergKP1.PublicKey, emergencyDelay)
	if err != nil {
		t.Fatalf("NewKeyLeaf emergency: %v", err)
	}
	tree1, err := BuildTree([]Leaf{leafDaily1, leafEmerg1})
	if err != nil {
		t.Fatalf("BuildTree(1): %v", err)
	}
	addr1, err := EncodeAddress(address.Regtest, tree1.Root())
	if err != nil {
		t.Fatalf("EncodeAddress(1): %v", err)
	}
	spk1 := ScriptPubKey(tree1.Root())

	// Wipe all secret material before recovery.
	hd.Zeroize(dailyKP1.PrivateKey)
	hd.Zeroize(emergKP1.PrivateKey)
	m1.Zeroize()

	// Step 2: Fresh deterministic restore from seed alone.
	m2, err := hd.NewMaster(seed)
	if err != nil {
		t.Fatalf("NewMaster(2): %v", err)
	}
	defer m2.Zeroize()
	dailyKP2, err := m2.DeriveKeyPair(dailyPath)
	if err != nil {
		t.Fatalf("restore daily: %v", err)
	}
	defer hd.Zeroize(dailyKP2.PrivateKey)
	emergKP2, err := m2.DeriveKeyPair(emergencyPath)
	if err != nil {
		t.Fatalf("restore emergency: %v", err)
	}
	defer hd.Zeroize(emergKP2.PrivateKey)

	leafDaily2, err := NewKeyLeaf(dailyKP2.Algorithm, dailyKP2.PublicKey, 0)
	if err != nil {
		t.Fatalf("restore NewKeyLeaf daily: %v", err)
	}
	leafEmerg2, err := NewKeyLeaf(emergKP2.Algorithm, emergKP2.PublicKey, emergencyDelay)
	if err != nil {
		t.Fatalf("restore NewKeyLeaf emergency: %v", err)
	}
	tree2, err := BuildTree([]Leaf{leafDaily2, leafEmerg2})
	if err != nil {
		t.Fatalf("BuildTree(2): %v", err)
	}
	if tree2.Root() != tree1.Root() {
		t.Fatalf("recovered root %x != original %x", tree2.Root(), tree1.Root())
	}
	addr2, err := EncodeAddress(address.Regtest, tree2.Root())
	if err != nil || addr2 != addr1 {
		t.Fatalf("recovered addr %q (err=%v) != original %q", addr2, err, addr1)
	}
	if !bytes.Equal(ScriptPubKey(tree2.Root()), spk1) {
		t.Fatalf("recovered scriptPubKey mismatch")
	}

	// Step 3: Spend both leaves after recovery.
	sighash := sha256.Sum256([]byte("dip-pq-0004-0005-vault-recovery-sighash"))

	dailyProof, err := SignSpend(tree2, 0, dailyKP2, sighash, address.Regtest)
	if err != nil {
		t.Fatalf("SignSpend recovered daily: %v", err)
	}
	if err := VerifySpend(tree1.Root(), dailyProof, sighash, address.Regtest, 0); err != nil {
		t.Fatalf("VerifySpend recovered daily: %v", err)
	}

	emergProof, err := SignSpend(tree2, 1, emergKP2, sighash, address.Regtest)
	if err != nil {
		t.Fatalf("SignSpend recovered emergency: %v", err)
	}
	if err := VerifySpend(tree1.Root(), emergProof, sighash, address.Regtest, emergencyDelay-1); !errors.Is(err, ErrRelativeLockActive) {
		t.Fatalf("premature emergency spend err = %v, want ErrRelativeLockActive", err)
	}
	if err := VerifySpend(tree1.Root(), emergProof, sighash, address.Regtest, emergencyDelay); err != nil {
		t.Fatalf("VerifySpend recovered emergency: %v", err)
	}

	// Step 4: Wrong seed must fail to sign for the original vault root.
	badSeed := bytes.Clone(seed)
	badSeed[0] ^= 0x01
	mBad, err := hd.NewMaster(badSeed)
	if err != nil {
		t.Fatalf("NewMaster badSeed: %v", err)
	}
	defer mBad.Zeroize()
	badDaily, err := mBad.DeriveKeyPair(dailyPath)
	if err != nil {
		t.Fatalf("DeriveKeyPair badSeed: %v", err)
	}
	defer hd.Zeroize(badDaily.PrivateKey)
	if _, err := SignSpend(tree1, 0, badDaily, sighash, address.Regtest); !errors.Is(err, ErrPubKeyMismatch) {
		t.Fatalf("wrong-seed SignSpend err = %v, want ErrPubKeyMismatch", err)
	}
}
