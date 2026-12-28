package hd

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/dogecoinpq/dogecoin-pq/pkg/address"
	"github.com/dogecoinpq/dogecoin-pq/pkg/pqc"
	"github.com/dogecoinpq/dogecoin-pq/pkg/txv3"
)

func TestDeterministicRecoveryAndIsolation(t *testing.T) {
	seed, _ := hex.DecodeString("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f")

	m1, err := NewMaster(seed)
	if err != nil {
		t.Fatalf("NewMaster 1: %v", err)
	}
	defer m1.Zeroize()

	m2, err := NewMaster(seed)
	if err != nil {
		t.Fatalf("NewMaster 2: %v", err)
	}
	defer m2.Zeroize()

	fp1, err := m1.Fingerprint()
	if err != nil {
		t.Fatalf("Fingerprint 1: %v", err)
	}
	fp2, err := m2.Fingerprint()
	if err != nil || fp1 != fp2 {
		t.Fatalf("Fingerprint mismatch: %x vs %x (%v)", fp1, fp2, err)
	}

	msg := []byte("dogecoin-pq DIP-PQ-0005 deterministic backup recovery test")
	ctx := []byte(pqc.DefaultContext)

	for _, alg := range pqc.Supported() {
		spec, _ := pqc.SpecOf(alg)
		t.Run(spec.Name, func(t *testing.T) {
			p := Path{
				Network:   address.Mainnet,
				Algorithm: alg,
				Account:   0,
				Change:    ChangeExternal,
				Index:     0,
			}
			addr1, kp1, err := m1.DeriveP2PQHAddress(p)
			if err != nil {
				t.Fatalf("DeriveP2PQHAddress 1: %v", err)
			}
			defer Zeroize(kp1.PrivateKey)
			addr2, kp2, err := m2.DeriveP2PQHAddress(p)
			if err != nil {
				t.Fatalf("DeriveP2PQHAddress 2: %v", err)
			}
			defer Zeroize(kp2.PrivateKey)
			if addr1 != addr2 || !bytes.Equal(kp1.PublicKey, kp2.PublicKey) || !bytes.Equal(kp1.PrivateKey, kp2.PrivateKey) {
				t.Fatal("deterministic recovery produced different keypair/address from identical seed")
			}

			sig, err := pqc.Sign(alg, kp1.PrivateKey, msg, ctx)
			if err != nil {
				t.Fatalf("Sign: %v", err)
			}
			ok, err := pqc.Verify(alg, kp2.PublicKey, msg, sig, ctx)
			if err != nil || !ok {
				t.Fatalf("Verify recovered keypair = (%v, %v), want (true, nil)", ok, err)
			}
		})
	}

	// Isolation 1: Hybrid 0x11 ML-DSA-44 half MUST NOT equal standalone ML-DSA-44 (0x01) at same path
	kpML44, err := m1.DeriveKeyPair(Path{Network: address.Mainnet, Algorithm: pqc.AlgMLDSA44, Account: 0, Change: 0, Index: 0})
	if err != nil {
		t.Fatal(err)
	}
	defer Zeroize(kpML44.PrivateKey)
	kpHyb, err := m1.DeriveKeyPair(Path{Network: address.Mainnet, Algorithm: pqc.AlgHybridSecp256k1MLDSA44, Account: 0, Change: 0, Index: 0})
	if err != nil {
		t.Fatal(err)
	}
	defer Zeroize(kpHyb.PrivateKey)
	if bytes.Equal(kpML44.PublicKey, kpHyb.PublicKey[33:]) {
		t.Fatal("Hybrid 0x11 and ML-DSA-44 0x01 reused the same ML-DSA-44 public key")
	}

	// Isolation 2: Network separation (mainnet vs testnet vs regtest)
	kpTest, err := m1.DeriveKeyPair(Path{Network: address.Testnet, Algorithm: pqc.AlgMLDSA44, Account: 0, Change: 0, Index: 0})
	if err != nil {
		t.Fatal(err)
	}
	defer Zeroize(kpTest.PrivateKey)
	if bytes.Equal(kpML44.PublicKey, kpTest.PublicKey) {
		t.Fatal("mainnet and testnet derived identical public keys")
	}

	// Isolation 3: Change role separation (external 0 vs internal 1 vs emergency 2)
	kpChg1, err := m1.DeriveKeyPair(Path{Network: address.Mainnet, Algorithm: pqc.AlgMLDSA44, Account: 0, Change: ChangeInternal, Index: 0})
	if err != nil {
		t.Fatal(err)
	}
	defer Zeroize(kpChg1.PrivateKey)
	kpChg2, err := m1.DeriveKeyPair(Path{Network: address.Mainnet, Algorithm: pqc.AlgMLDSA44, Account: 0, Change: ChangeEmergency, Index: 0})
	if err != nil {
		t.Fatal(err)
	}
	defer Zeroize(kpChg2.PrivateKey)
	if bytes.Equal(kpML44.PublicKey, kpChg1.PublicKey) || bytes.Equal(kpML44.PublicKey, kpChg2.PublicKey) || bytes.Equal(kpChg1.PublicKey, kpChg2.PublicKey) {
		t.Fatal("distinct change roles derived identical public keys")
	}
}

func TestMasterLifecycleAndZeroize(t *testing.T) {
	if _, err := NewMaster(make([]byte, 31)); !errors.Is(err, ErrInvalidSeedLength) {
		t.Fatalf("31-byte seed err = %v, want ErrInvalidSeedLength", err)
	}
	if _, err := NewMaster(make([]byte, 129)); !errors.Is(err, ErrInvalidSeedLength) {
		t.Fatalf("129-byte seed err = %v, want ErrInvalidSeedLength", err)
	}

	validPath := Path{Network: address.Mainnet, Algorithm: pqc.AlgMLDSA44, Account: 0, Change: ChangeExternal, Index: 0}

	// 1. Nil master must reject every public method and tolerate Zeroize.
	var nilMaster *Master
	if nilMaster.IsActive() {
		t.Fatal("nil Master reported IsActive() == true")
	}
	nilMaster.Zeroize()
	if kp, err := nilMaster.DeriveKeyPair(validPath); !errors.Is(err, ErrMasterUninitialized) || kp != nil {
		t.Fatalf("nil DeriveKeyPair = (%v, %v), want (nil, ErrMasterUninitialized)", kp, err)
	}
	if addr, kp, err := nilMaster.DeriveP2PQHAddress(validPath); !errors.Is(err, ErrMasterUninitialized) || addr != "" || kp != nil {
		t.Fatalf("nil DeriveP2PQHAddress = (%q, %v, %v), want empty + ErrMasterUninitialized", addr, kp, err)
	}
	if _, err := nilMaster.Fingerprint(); !errors.Is(err, ErrMasterUninitialized) {
		t.Fatalf("nil Fingerprint err = %v, want ErrMasterUninitialized", err)
	}

	// 2. Uninitialized zero-value Master{} must reject every public method and tolerate Zeroize.
	var uninit Master
	if uninit.IsActive() {
		t.Fatal("uninitialized Master reported IsActive() == true")
	}
	if kp, err := uninit.DeriveKeyPair(validPath); !errors.Is(err, ErrMasterUninitialized) || kp != nil {
		t.Fatalf("uninit DeriveKeyPair = (%v, %v), want (nil, ErrMasterUninitialized)", kp, err)
	}
	if addr, kp, err := uninit.DeriveP2PQHAddress(validPath); !errors.Is(err, ErrMasterUninitialized) || addr != "" || kp != nil {
		t.Fatalf("uninit DeriveP2PQHAddress = (%q, %v, %v), want empty + ErrMasterUninitialized", addr, kp, err)
	}
	if _, err := uninit.Fingerprint(); !errors.Is(err, ErrMasterUninitialized) {
		t.Fatalf("uninit Fingerprint err = %v, want ErrMasterUninitialized", err)
	}
	uninit.Zeroize()
	uninit.Zeroize()
	if kp, err := uninit.DeriveKeyPair(validPath); !errors.Is(err, ErrMasterUninitialized) || kp != nil {
		t.Fatalf("uninit after Zeroize DeriveKeyPair = (%v, %v), want (nil, ErrMasterUninitialized)", kp, err)
	}

	// 3. Active master validates bad paths and transitions cleanly to retired on Zeroize.
	m, err := NewMaster(make([]byte, 64))
	if err != nil {
		t.Fatalf("64-byte BIP-39 seed: %v", err)
	}
	if !m.IsActive() {
		t.Fatal("initialized Master reported IsActive() == false")
	}
	for _, bad := range []Path{
		{Network: "bc", Algorithm: pqc.AlgMLDSA44},
		{Network: address.Mainnet, Algorithm: pqc.AlgorithmID(0x99)},
		{Network: address.Mainnet, Algorithm: pqc.AlgMLDSA44, Change: 3},
	} {
		if kp, err := m.DeriveKeyPair(bad); !errors.Is(err, ErrInvalidPath) || kp != nil {
			t.Fatalf("bad path %+v = (%v, %v), want (nil, ErrInvalidPath)", bad, kp, err)
		}
	}

	// Retire master via Zeroize and verify repeated Zeroize is idempotent.
	m.Zeroize()
	m.Zeroize()
	if m.IsActive() {
		t.Fatal("retired Master reported IsActive() == true")
	}
	var zero [32]byte
	if m.prk != zero {
		t.Fatal("Zeroize did not clear Master PRK")
	}
	if kp, err := m.DeriveKeyPair(validPath); !errors.Is(err, ErrMasterRetired) || kp != nil {
		t.Fatalf("retired DeriveKeyPair = (%v, %v), want (nil, ErrMasterRetired)", kp, err)
	}
	if addr, kp, err := m.DeriveP2PQHAddress(validPath); !errors.Is(err, ErrMasterRetired) || addr != "" || kp != nil {
		t.Fatalf("retired DeriveP2PQHAddress = (%q, %v, %v), want empty + ErrMasterRetired", addr, kp, err)
	}
	if _, err := m.Fingerprint(); !errors.Is(err, ErrMasterRetired) {
		t.Fatalf("retired Fingerprint err = %v, want ErrMasterRetired", err)
	}
}

func TestBackupManifestRoundTripAndSpendability(t *testing.T) {
	seed, _ := hex.DecodeString("101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f")
	origMaster, err := NewMaster(seed)
	if err != nil {
		t.Fatal(err)
	}
	fp, err := origMaster.Fingerprint()
	if err != nil {
		t.Fatal(err)
	}

	// Build Entry 0: standard single-key Hybrid 0x11 P2PQH output.
	p2pqhPath := Path{Network: address.Regtest, Algorithm: pqc.AlgHybridSecp256k1MLDSA44, Account: 0, Change: ChangeExternal, Index: 7}
	p2pqhAddr, origP2PQHKP, err := origMaster.DeriveP2PQHAddress(p2pqhPath)
	if err != nil {
		t.Fatal(err)
	}
	origPKHash, _ := address.PubKeyHash(origP2PQHKP.Algorithm, origP2PQHKP.PublicKey)
	origP2PQHSpk, err := txv3.P2PQHScriptPubKey(origP2PQHKP.Algorithm, origPKHash)
	if err != nil {
		t.Fatal(err)
	}
	Zeroize(origP2PQHKP.PrivateKey)

	// Build Entry 1: 3-leaf Merkle policy_tree (local Hybrid daily + external co-signer ML-DSA-44 + local SLH-DSA-128s emergency timelock).
	dailyPath := Path{Network: address.Regtest, Algorithm: pqc.AlgHybridSecp256k1MLDSA44, Account: 1, Change: ChangeExternal, Index: 0}
	emergPath := Path{Network: address.Regtest, Algorithm: pqc.AlgSLHDSASHA2128s, Account: 1, Change: ChangeEmergency, Index: 0}
	dailyKP, err := origMaster.DeriveKeyPair(dailyPath)
	if err != nil {
		t.Fatal(err)
	}
	emergKP, err := origMaster.DeriveKeyPair(emergPath)
	if err != nil {
		t.Fatal(err)
	}
	cosignerKP, err := pqc.GenerateKey(pqc.AlgMLDSA44)
	if err != nil {
		t.Fatal(err)
	}

	cosignerScript := []byte{0x04, 0xaa, 0xbb, 0xcc, 0xdd}
	emergScript := []byte{0x63, 0x04, 0x00, 0x01, 0x02, 0x03, 0xb1, 0x75}
	leaves := [][32]byte{
		ComputePolicyLeafHash(PolicyLeafDomain, dailyKP.Algorithm, dailyKP.PublicKey, nil),
		ComputePolicyLeafHash(PolicyLeafDomain, cosignerKP.Algorithm, cosignerKP.PublicKey, cosignerScript),
		ComputePolicyLeafHash(PolicyLeafDomain, emergKP.Algorithm, emergKP.PublicKey, emergScript),
	}
	expectedRoot, _, err := computePolicyMerkleRootAndProof(PolicyBranchDomain, leaves, 0)
	if err != nil {
		t.Fatal(err)
	}
	Zeroize(dailyKP.PrivateKey)
	Zeroize(emergKP.PrivateKey)
	Zeroize(cosignerKP.PrivateKey)
	origMaster.Zeroize()

	manifest := &BackupManifest{
		Schema:               ManifestSchema,
		Version:              ManifestVersion,
		Network:              address.Regtest,
		MasterFingerprintHex: hex.EncodeToString(fp[:]),
		DiscoveryBounds: DiscoveryBounds{
			MaxAccountGap: 5,
			MaxAddressGap: 20,
			MaxChangeGap:  20,
		},
		Accounts: []AccountDescriptor{
			{Algorithm: pqc.AlgHybridSecp256k1MLDSA44, Account: 0, Change: ChangeExternal},
			{Algorithm: pqc.AlgHybridSecp256k1MLDSA44, Account: 1, Change: ChangeExternal},
			{Algorithm: pqc.AlgSLHDSASHA2128s, Account: 1, Change: ChangeEmergency},
		},
		Entries: []ManifestEntry{
			{
				Label:             "daily-p2pqh",
				Kind:              EntryKindP2PQH,
				Path:              &p2pqhPath,
				ExpectedAddress:   p2pqhAddr,
				ExpectedOutputHex: hex.EncodeToString(origP2PQHSpk),
			},
			{
				Label:             "vault-policy-tree",
				Kind:              EntryKindPolicyTree,
				ExpectedOutputHex: hex.EncodeToString(expectedRoot[:]),
				Policy: &PolicyTreeManifest{
					LeafDomain:   PolicyLeafDomain,
					BranchDomain: PolicyBranchDomain,
					Participants: []ParticipantDescriptor{
						{ID: "self-daily", Role: "primary", Local: true, Algorithm: pqc.AlgHybridSecp256k1MLDSA44, Path: &dailyPath},
						{ID: "cosigner-1", Role: "co-signer", Local: false, Algorithm: pqc.AlgMLDSA44, PubKeyHex: hex.EncodeToString(cosignerKP.PublicKey)},
						{ID: "self-emergency", Role: "emergency-fallback", Local: true, Algorithm: pqc.AlgSLHDSASHA2128s, Path: &emergPath},
					},
					Leaves: []PolicyLeafDescriptor{
						{ParticipantID: "self-daily"},
						{ParticipantID: "cosigner-1", ScriptHex: hex.EncodeToString(cosignerScript)},
						{ParticipantID: "self-emergency", ScriptHex: hex.EncodeToString(emergScript)},
					},
				},
			},
		},
	}

	t.Run("descriptor-bounds", func(t *testing.T) {
		bad := *manifest
		bad.Entries = append([]ManifestEntry(nil), manifest.Entries...)
		bad.Entries[0].ExpectedAddress = "invalid"
		if err := bad.Validate(); err == nil {
			t.Fatal("malformed address accepted")
		}
		bad = *manifest
		bad.Accounts = manifest.Accounts[:1]
		if err := bad.Validate(); err == nil {
			t.Fatal("missing account registrations accepted")
		}
		bad = *manifest
		bad.Entries = append([]ManifestEntry(nil), manifest.Entries...)
		pol := *bad.Entries[1].Policy
		pol.BranchDomain = "unknown"
		bad.Entries[1].Policy = &pol
		if err := bad.Validate(); err == nil {
			t.Fatal("unknown policy domain accepted")
		}
		if _, err := UnmarshalManifest(make([]byte, MaxManifestBytes+1)); !errors.Is(err, ErrManifestInvalid) {
			t.Fatal("oversized manifest accepted")
		}
	})
	rawJSON, err := MarshalManifest(manifest)
	if err != nil {
		t.Fatalf("MarshalManifest: %v", err)
	}

	// Simulate fresh restore on a new device from (seed + public JSON manifest).
	restoredManifest, err := UnmarshalManifest(rawJSON)
	if err != nil {
		t.Fatalf("UnmarshalManifest: %v", err)
	}
	restoredMaster, err := NewMaster(seed)
	if err != nil {
		t.Fatal(err)
	}
	defer restoredMaster.Zeroize()

	// 1. Restore Entry 0 (P2PQH) and prove live Tx v3 spendability.
	recP2PQH, err := restoredMaster.RecoverEntry(restoredManifest, 0, 0)
	if err != nil {
		t.Fatalf("RecoverEntry(p2pqh): %v", err)
	}
	defer Zeroize(recP2PQH.KeyPair.PrivateKey)
	publicJSON, err := json.Marshal(recP2PQH)
	if err != nil || bytes.Contains(publicJSON, []byte("KeyPair")) || bytes.Contains(publicJSON, []byte("PrivateKey")) {
		t.Fatal("recovered keys must stay out of JSON")
	}
	if recP2PQH.Address != p2pqhAddr || !bytes.Equal(recP2PQH.ScriptPubKey, origP2PQHSpk) {
		t.Fatal("restored P2PQH address or scriptPubKey mismatch")
	}

	spendTx := &txv3.Tx{
		Version: txv3.Version3,
		Inputs:  []txv3.TxIn{{PrevTxID: [32]byte{0x99}, PrevVout: 0, Sequence: 0xffffffff}},
		Outputs: []txv3.TxOut{{ValueKoinu: 49_900_000_000, ScriptPubKey: recP2PQH.ScriptPubKey}},
	}
	prevouts := []txv3.TxOut{{ValueKoinu: 50_000_000_000, ScriptPubKey: recP2PQH.ScriptPubKey}}
	if err := txv3.SignP2PQHInput(spendTx, prevouts, 0, address.Regtest, txv3.SigHashAll, recP2PQH.KeyPair); err != nil {
		t.Fatalf("SignP2PQHInput(restored): %v", err)
	}
	if err := txv3.VerifyP2PQHInput(spendTx, prevouts, 0, address.Regtest); err != nil {
		t.Fatalf("VerifyP2PQHInput(restored): %v", err)
	}

	// 2. Restore Entry 1 (policy_tree) for both local leaves (leaf 0 Hybrid and leaf 2 SLH-DSA emergency) and prove spendability.
	spendDigest := sha256.Sum256([]byte("dogecoin-pq:policy-spend-test"))
	ctx := []byte("dogecoin-pq:tx:v3:regtest")
	for _, leafIdx := range []int{0, 2} {
		recPol, err := restoredMaster.RecoverEntry(restoredManifest, 1, leafIdx)
		if err != nil {
			t.Fatalf("RecoverEntry(policy_tree, leaf=%d): %v", leafIdx, err)
		}
		defer Zeroize(recPol.KeyPair.PrivateKey)
		if recPol.PolicyRoot != expectedRoot {
			t.Fatalf("leaf %d restored PolicyRoot=%x != %x", leafIdx, recPol.PolicyRoot, expectedRoot)
		}
		sig, err := pqc.Sign(recPol.KeyPair.Algorithm, recPol.KeyPair.PrivateKey, spendDigest[:], ctx)
		if err != nil {
			t.Fatalf("Sign(leaf=%d): %v", leafIdx, err)
		}
		if err := VerifyPolicyLeafSpend(expectedRoot, PolicyLeafDomain, PolicyBranchDomain,
			recPol.KeyPair.Algorithm, recPol.KeyPair.PublicKey, recPol.SpendScript, recPol.MerkleProof,
			spendDigest[:], sig, ctx); err != nil {
			t.Fatalf("VerifyPolicyLeafSpend(leaf=%d): %v", leafIdx, err)
		}
		// Check format bounds before proof evaluation.
		for _, tc := range []struct {
			domain string
			proof  [][32]byte
		}{
			{"other", recPol.MerkleProof}, {PolicyBranchDomain, make([][32]byte, 7)},
		} {
			if err := VerifyPolicyLeafSpend(expectedRoot, PolicyLeafDomain, tc.domain, recPol.KeyPair.Algorithm,
				recPol.KeyPair.PublicKey, recPol.SpendScript, tc.proof, spendDigest[:], sig, ctx); err != ErrPolicyProofInvalid {
				t.Fatal("unexpected policy proof domain or depth accepted")
			}
		}
		// Tampering one proof byte must fail clearly.
		badProof := append([][32]byte(nil), recPol.MerkleProof...)
		badProof[0][0] ^= 0x01
		if err := VerifyPolicyLeafSpend(expectedRoot, PolicyLeafDomain, PolicyBranchDomain,
			recPol.KeyPair.Algorithm, recPol.KeyPair.PublicKey, recPol.SpendScript, badProof,
			spendDigest[:], sig, ctx); !errors.Is(err, ErrPolicyProofInvalid) {
			t.Fatalf("expected ErrPolicyProofInvalid for tampered proof, got %v", err)
		}
	}

	// 3. Missing-policy & negative recovery cases must fail clearly.
	t.Run("missing-policy-fails-clearly", func(t *testing.T) {
		missingPol := *restoredManifest
		missingPol.Entries = append([]ManifestEntry(nil), restoredManifest.Entries...)
		missingPol.Entries[1].Policy = nil
		if _, err := restoredMaster.RecoverEntry(&missingPol, 1, 0); !errors.Is(err, ErrMissingPolicyMetadata) {
			t.Fatalf("expected ErrMissingPolicyMetadata when policy omitted, got %v", err)
		}

		// Missing co-signer pubkey fails clearly.
		noCosigner := *restoredManifest
		polCopy := *restoredManifest.Entries[1].Policy
		polCopy.Participants = append([]ParticipantDescriptor(nil), polCopy.Participants...)
		polCopy.Participants[1].PubKeyHex = ""
		noCosigner.Entries = []ManifestEntry{restoredManifest.Entries[0], {
			Label:             "vault-policy-tree",
			Kind:              EntryKindPolicyTree,
			ExpectedOutputHex: restoredManifest.Entries[1].ExpectedOutputHex,
			Policy:            &polCopy,
		}}
		if _, err := restoredMaster.RecoverEntry(&noCosigner, 1, 0); !errors.Is(err, ErrMissingPolicyMetadata) {
			t.Fatalf("expected ErrMissingPolicyMetadata when co-signer pubkey omitted, got %v", err)
		}

		// Attempting to spend external co-signer leaf fails clearly.
		if _, err := restoredMaster.RecoverEntry(restoredManifest, 1, 1); !errors.Is(err, ErrMissingPolicyMetadata) {
			t.Fatalf("expected ErrMissingPolicyMetadata when selecting non-local co-signer leaf, got %v", err)
		}

		// Omitting a leaf's script changes the reconstructed root and fails with ErrRecoveredOutputMismatch.
		noScriptPol := *restoredManifest.Entries[1].Policy
		noScriptPol.Leaves = append([]PolicyLeafDescriptor(nil), noScriptPol.Leaves...)
		noScriptPol.Leaves[2].ScriptHex = ""
		noScriptManifest := *restoredManifest
		noScriptManifest.Entries = []ManifestEntry{restoredManifest.Entries[0], {
			Label:             "vault-policy-tree",
			Kind:              EntryKindPolicyTree,
			ExpectedOutputHex: restoredManifest.Entries[1].ExpectedOutputHex,
			Policy:            &noScriptPol,
		}}
		if _, err := restoredMaster.RecoverEntry(&noScriptManifest, 1, 0); !errors.Is(err, ErrRecoveredOutputMismatch) {
			t.Fatalf("expected ErrRecoveredOutputMismatch when leaf script omitted, got %v", err)
		}

		// Wrong master seed fails with ErrFingerprintMismatch.
		otherSeed, _ := hex.DecodeString("ffeeddccbbaa99887766554433221100ffeeddccbbaa99887766554433221100")
		wrongMaster, _ := NewMaster(otherSeed)
		defer wrongMaster.Zeroize()
		if _, err := wrongMaster.RecoverEntry(restoredManifest, 0, 0); !errors.Is(err, ErrFingerprintMismatch) {
			t.Fatalf("expected ErrFingerprintMismatch for wrong seed, got %v", err)
		}

		// Retired master cannot recover manifest entries.
		retiredMaster, _ := NewMaster(seed)
		retiredMaster.Zeroize()
		if _, err := retiredMaster.RecoverEntry(restoredManifest, 0, 0); !errors.Is(err, ErrMasterRetired) {
			t.Fatalf("expected ErrMasterRetired, got %v", err)
		}

		// Unknown / accidental secret field rejected strictly by UnmarshalManifest.
		badJSON := bytes.Replace(rawJSON, []byte(`"version": 1,`), []byte(`"version": 1, "private_key_hex": "deadbeef",`), 1)
		if _, err := UnmarshalManifest(badJSON); !errors.Is(err, ErrManifestInvalid) {
			t.Fatalf("expected ErrManifestInvalid for unknown secret field, got %v", err)
		}
	})
}

func TestHDPQSyntheticVectors(t *testing.T) {
	path := filepath.Join("..", "..", "vectors", "hd_pq_v1.json")
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	var vf struct {
		Schema           string `json:"schema"`
		MasterSalt       string `json:"master_salt"`
		DeriveDomain     string `json:"derive_domain"`
		PublicTestSeed   string `json:"public_test_seed_hex"`
		PRKDigestSHA256  string `json:"prk_sha256_hex"`
		DerivedAddresses []struct {
			Name            string `json:"name"`
			Network         string `json:"network"`
			AlgID           byte   `json:"alg_id"`
			Account         uint32 `json:"account"`
			Change          uint32 `json:"change"`
			Index           uint32 `json:"index"`
			PubKeyHashHex   string `json:"pubkey_hash_hex"`
			P2PQHAddress    string `json:"p2pqh_address"`
			ECDSAPubKeyHex  string `json:"ecdsa_pubkey_hex,omitempty"`
			SLHDSAPubKeyHex string `json:"slhdsa_pubkey_hex,omitempty"`
		} `json:"derived_addresses"`
	}
	if err := json.Unmarshal(raw, &vf); err != nil {
		t.Fatalf("unmarshal vectors: %v", err)
	}
	if vf.MasterSalt != MasterSalt || vf.DeriveDomain != DeriveDomain {
		t.Fatalf("domain mismatch: salt=%q derive=%q", vf.MasterSalt, vf.DeriveDomain)
	}
	seed, err := hex.DecodeString(vf.PublicTestSeed)
	if err != nil {
		t.Fatalf("decode test seed: %v", err)
	}
	m, err := NewMaster(seed)
	if err != nil {
		t.Fatalf("NewMaster: %v", err)
	}
	defer m.Zeroize()

	prkDigest := sha256.Sum256(m.prk[:])
	if hex.EncodeToString(prkDigest[:]) != vf.PRKDigestSHA256 {
		t.Fatalf("prk sha256 = %x, want %s", prkDigest, vf.PRKDigestSHA256)
	}

	for _, tc := range vf.DerivedAddresses {
		t.Run(tc.Name, func(t *testing.T) {
			addr, kp, err := m.DeriveP2PQHAddress(Path{
				Network:   address.Network(tc.Network),
				Algorithm: pqc.AlgorithmID(tc.AlgID),
				Account:   tc.Account,
				Change:    tc.Change,
				Index:     tc.Index,
			})
			if err != nil {
				t.Fatalf("DeriveP2PQHAddress: %v", err)
			}
			defer Zeroize(kp.PrivateKey)

			if addr != tc.P2PQHAddress {
				t.Fatalf("address = %q, want %q", addr, tc.P2PQHAddress)
			}
			pkHash, err := address.PubKeyHash(kp.Algorithm, kp.PublicKey)
			if err != nil {
				t.Fatal(err)
			}
			if hex.EncodeToString(pkHash[:]) != tc.PubKeyHashHex {
				t.Fatalf("pubkey_hash = %x, want %s", pkHash, tc.PubKeyHashHex)
			}
			if tc.ECDSAPubKeyHex != "" && hex.EncodeToString(kp.PublicKey[:33]) != tc.ECDSAPubKeyHex {
				t.Fatalf("ecdsa_pubkey = %x, want %s", kp.PublicKey[:33], tc.ECDSAPubKeyHex)
			}
			if tc.SLHDSAPubKeyHex != "" && hex.EncodeToString(kp.PublicKey) != tc.SLHDSAPubKeyHex {
				t.Fatalf("slhdsa_pubkey = %x, want %s", kp.PublicKey, tc.SLHDSAPubKeyHex)
			}
		})
	}
}

func TestMasterRetirement(t *testing.T) {
	m, err := NewMaster(make([]byte, 32))
	if err != nil {
		t.Fatal(err)
	}
	alias := *m
	m.Zeroize()
	m.Zeroize()
	p := Path{Network: address.Regtest, Algorithm: pqc.AlgMLDSA44}
	for _, inactive := range []*Master{nil, {}, m, &alias} {
		inactive.Zeroize()
		if key, err := inactive.DeriveKeyPair(p); key != nil || !errors.Is(err, ErrInactiveMaster) {
			t.Fatal("inactive master returned a key or wrong error")
		}
		if addr, key, err := inactive.DeriveP2PQHAddress(p); addr != "" || key != nil || !errors.Is(err, ErrInactiveMaster) {
			t.Fatal("inactive master returned an address or wrong error")
		}
	}
}

func TestConcurrentRetirement(t *testing.T) {
	m, err := NewMaster(make([]byte, 32))
	if err != nil {
		t.Fatal(err)
	}
	p := Path{Network: address.Regtest, Algorithm: pqc.AlgMLDSA44}
	done := make(chan error, 1)
	go func() {
		kp, err := m.DeriveKeyPair(p)
		if kp != nil {
			clear(kp.PrivateKey)
		}
		done <- err
	}()
	m.Zeroize()
	if err := <-done; err != nil && !errors.Is(err, ErrInactiveMaster) {
		t.Fatal(err)
	}
	if kp, err := m.DeriveKeyPair(p); kp != nil || !errors.Is(err, ErrInactiveMaster) {
		t.Fatal("retired master still active")
	}
}

// Expected digest computed independently from the public SLH-DSA fixture
// with literal length bytes 00 00 00 20 and 00 00 00 03.
func TestPolicyLeafBigEndianLengths(t *testing.T) {
	pub, err := hex.DecodeString("03ed541907a92fc1653b1ce7cce8cdb04e3d2774c58a4b7336fd125ef611f44e")
	if err != nil {
		t.Fatal(err)
	}
	got := ComputePolicyLeafHash(PolicyLeafDomain, pqc.AlgSLHDSASHA2128s, pub, []byte{1, 2, 3})
	if hex.EncodeToString(got[:]) != "0c8e4259512358c64704a608c3b8e255dc49db8b863baadbc35cacacdf0edbe1" {
		t.Fatal("policy leaf length framing changed")
	}
}
