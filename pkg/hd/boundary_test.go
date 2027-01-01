package hd

import (
	"bytes"
	"encoding/hex"
	"errors"
	"strings"
	"sync"
	"testing"

	"github.com/dogecoinpq/dogecoin-pq/pkg/address"
	"github.com/dogecoinpq/dogecoin-pq/pkg/pqc"
	"github.com/dogecoinpq/dogecoin-pq/pkg/txv3"
)

func TestMasterLifecycleConcurrencyAndPathBoundaries(t *testing.T) {
	// 1. Seed length bounds
	if _, err := NewMaster(make([]byte, MinSeedBytes-1)); !errors.Is(err, ErrInvalidSeedLength) {
		t.Fatalf("short seed err = %v", err)
	}
	if _, err := NewMaster(make([]byte, MaxSeedBytes+1)); !errors.Is(err, ErrInvalidSeedLength) {
		t.Fatalf("long seed err = %v", err)
	}
	mMin, err := NewMaster(bytes.Repeat([]byte{0x11}, MinSeedBytes))
	if err != nil {
		t.Fatalf("NewMaster(min): %v", err)
	}
	defer mMin.Zeroize()
	mMax, err := NewMaster(bytes.Repeat([]byte{0x22}, MaxSeedBytes))
	if err != nil {
		t.Fatalf("NewMaster(max): %v", err)
	}
	defer mMax.Zeroize()
	if !mMin.IsActive() || !mMax.IsActive() {
		t.Fatal("freshly created masters must be active")
	}

	// 2. Nil and zero-value Master guards
	validPath := Path{
		Network:   address.Regtest,
		Algorithm: pqc.AlgMLDSA44,
		Account:   0,
		Change:    ChangeExternal,
		Index:     0,
	}
	var zeroMaster Master
	var nilMaster *Master
	for _, tc := range []struct {
		name string
		m    *Master
	}{
		{"nil", nilMaster},
		{"zero", &zeroMaster},
	} {
		if tc.m.IsActive() {
			t.Fatalf("%s master reported active", tc.name)
		}
		if _, err := tc.m.Fingerprint(); !errors.Is(err, ErrMasterUninitialized) || !errors.Is(err, ErrInactiveMaster) {
			t.Fatalf("%s Fingerprint err = %v", tc.name, err)
		}
		if _, err := tc.m.DeriveKeyPair(validPath); !errors.Is(err, ErrMasterUninitialized) {
			t.Fatalf("%s DeriveKeyPair err = %v", tc.name, err)
		}
		if _, _, err := tc.m.DeriveP2PQHAddress(validPath); !errors.Is(err, ErrMasterUninitialized) {
			t.Fatalf("%s DeriveP2PQHAddress err = %v", tc.name, err)
		}
		tc.m.Zeroize() // must not panic
	}

	// 3. Path.Validate rejection cases
	badPaths := []Path{
		{Network: "signet", Algorithm: pqc.AlgMLDSA44},
		{Network: address.Mainnet, Algorithm: pqc.AlgFNDSA512},
		{Network: address.Mainnet, Algorithm: pqc.AlgMLDSA44, Change: ChangeEmergency + 1},
	}
	for i, bp := range badPaths {
		if err := bp.Validate(); !errors.Is(err, ErrInvalidPath) {
			t.Fatalf("badPaths[%d].Validate() err = %v, want ErrInvalidPath", i, err)
		}
		if _, err := mMin.DeriveKeyPair(bp); !errors.Is(err, ErrInvalidPath) {
			t.Fatalf("DeriveKeyPair(badPaths[%d]) err = %v, want ErrInvalidPath", i, err)
		}
	}

	// 4. Network & role domain separation across all networks
	addrMain, kpMain, err := mMin.DeriveP2PQHAddress(Path{Network: address.Mainnet, Algorithm: pqc.AlgHybridSecp256k1MLDSA44, Account: 0, Change: ChangeExternal, Index: 0})
	if err != nil {
		t.Fatalf("DeriveP2PQHAddress(mainnet): %v", err)
	}
	defer Zeroize(kpMain.PrivateKey)
	addrTest, kpTest, err := mMin.DeriveP2PQHAddress(Path{Network: address.Testnet, Algorithm: pqc.AlgHybridSecp256k1MLDSA44, Account: 0, Change: ChangeExternal, Index: 0})
	if err != nil {
		t.Fatalf("DeriveP2PQHAddress(testnet): %v", err)
	}
	defer Zeroize(kpTest.PrivateKey)
	addrEmg, kpEmg, err := mMin.DeriveP2PQHAddress(Path{Network: address.Mainnet, Algorithm: pqc.AlgHybridSecp256k1MLDSA44, Account: 0, Change: ChangeEmergency, Index: 0})
	if err != nil {
		t.Fatalf("DeriveP2PQHAddress(emergency): %v", err)
	}
	defer Zeroize(kpEmg.PrivateKey)
	if bytes.Equal(kpMain.PublicKey, kpTest.PublicKey) || bytes.Equal(kpMain.PublicKey, kpEmg.PublicKey) || addrMain == addrTest || addrMain == addrEmg {
		t.Fatal("domain separation failed across network or change role")
	}

	// 5. Concurrent DeriveKeyPair + Zeroize race-safety check
	raceMaster, err := NewMaster(bytes.Repeat([]byte{0x55}, 64))
	if err != nil {
		t.Fatalf("NewMaster(race): %v", err)
	}
	expectedKP, err := raceMaster.DeriveKeyPair(validPath)
	if err != nil {
		t.Fatalf("expected DeriveKeyPair: %v", err)
	}
	defer Zeroize(expectedKP.PrivateKey)

	var wg sync.WaitGroup
	errCh := make(chan error, 16)
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 4; j++ {
				kp, derr := raceMaster.DeriveKeyPair(validPath)
				if derr != nil {
					if !errors.Is(derr, ErrMasterRetired) {
						errCh <- derr
					}
					return
				}
				if !bytes.Equal(kp.PublicKey, expectedKP.PublicKey) {
					Zeroize(kp.PrivateKey)
					errCh <- errors.New("concurrent derivation returned non-deterministic pubkey")
					return
				}
				Zeroize(kp.PrivateKey)
			}
		}()
	}
	raceMaster.Zeroize()
	wg.Wait()
	close(errCh)
	for cerr := range errCh {
		t.Fatalf("concurrent race error: %v", cerr)
	}

	// Post-Zeroize state must reject all operations cleanly.
	if raceMaster.IsActive() {
		t.Fatal("retired master still reports active")
	}
	if _, err := raceMaster.Fingerprint(); !errors.Is(err, ErrMasterRetired) {
		t.Fatalf("retired Fingerprint err = %v", err)
	}
	if _, err := raceMaster.DeriveKeyPair(validPath); !errors.Is(err, ErrMasterRetired) {
		t.Fatalf("retired DeriveKeyPair err = %v", err)
	}
	var allZero [32]byte
	if raceMaster.prk != allZero {
		t.Fatal("Zeroize did not wipe master PRK bytes")
	}
}

func TestBackupManifestValidateMarshalUnmarshalAndRecoveryGuards(t *testing.T) {
	master, err := NewMaster(bytes.Repeat([]byte{0x7a}, 48))
	if err != nil {
		t.Fatalf("NewMaster: %v", err)
	}
	defer master.Zeroize()
	otherMaster, err := NewMaster(bytes.Repeat([]byte{0x7b}, 48))
	if err != nil {
		t.Fatalf("NewMaster(other): %v", err)
	}
	defer otherMaster.Zeroize()

	fp, err := master.Fingerprint()
	if err != nil {
		t.Fatalf("Fingerprint: %v", err)
	}

	p0 := Path{Network: address.Regtest, Algorithm: pqc.AlgMLDSA44, Account: 0, Change: ChangeExternal, Index: 0}
	p1 := Path{Network: address.Regtest, Algorithm: pqc.AlgMLDSA44, Account: 0, Change: ChangeEmergency, Index: 1}
	addr0, kp0, err := master.DeriveP2PQHAddress(p0)
	if err != nil {
		t.Fatalf("DeriveP2PQHAddress(p0): %v", err)
	}
	defer Zeroize(kp0.PrivateKey)
	kp1, err := master.DeriveKeyPair(p1)
	if err != nil {
		t.Fatalf("DeriveKeyPair(p1): %v", err)
	}
	defer Zeroize(kp1.PrivateKey)

	pkHash0, _ := address.PubKeyHash(kp0.Algorithm, kp0.PublicKey)
	spk0, _ := txv3.P2PQHScriptPubKey(kp0.Algorithm, pkHash0)

	extKP, err := pqc.GenerateKey(pqc.AlgMLDSA44)
	if err != nil {
		t.Fatalf("GenerateKey(ext): %v", err)
	}
	defer Zeroize(extKP.PrivateKey)

	// Build a 3-leaf (odd) policy tree: 2 local participants + 1 external co-signer
	leaf0 := ComputePolicyLeafHash(PolicyLeafDomain, kp0.Algorithm, kp0.PublicKey, []byte{0x01, 0x02})
	leaf1 := ComputePolicyLeafHash(PolicyLeafDomain, extKP.Algorithm, extKP.PublicKey, []byte{0x03})
	leaf2 := ComputePolicyLeafHash(PolicyLeafDomain, kp1.Algorithm, kp1.PublicKey, []byte{0x04, 0x05})
	root3, _, err := computePolicyMerkleRootAndProof(PolicyBranchDomain, [][32]byte{leaf0, leaf1, leaf2}, 2)
	if err != nil {
		t.Fatalf("computePolicyMerkleRootAndProof: %v", err)
	}

	makeValidManifest := func() *BackupManifest {
		p0Copy := p0
		p1Copy := p1
		return &BackupManifest{
			Schema:               ManifestSchema,
			Version:              ManifestVersion,
			Network:              address.Regtest,
			MasterFingerprintHex: hex.EncodeToString(fp[:]),
			DiscoveryBounds: DiscoveryBounds{
				MaxAccountGap: 5,
				MaxAddressGap: 20,
				MaxChangeGap:  10,
			},
			Accounts: []AccountDescriptor{
				{Algorithm: pqc.AlgMLDSA44, Account: 0, Change: ChangeExternal},
				{Algorithm: pqc.AlgMLDSA44, Account: 0, Change: ChangeEmergency},
			},
			Entries: []ManifestEntry{
				{
					Label:             "primary-p2pqh",
					Kind:              EntryKindP2PQH,
					Path:              &p0Copy,
					ExpectedAddress:   addr0,
					ExpectedOutputHex: hex.EncodeToString(spk0),
				},
				{
					Label: "odd-3leaf-policy",
					Kind:  EntryKindPolicyTree,
					Policy: &PolicyTreeManifest{
						LeafDomain:   PolicyLeafDomain,
						BranchDomain: PolicyBranchDomain,
						Participants: []ParticipantDescriptor{
							{ID: "local-0", Role: "hot", Local: true, Algorithm: pqc.AlgMLDSA44, Path: &p0Copy},
							{ID: "ext-1", Role: "cosigner", Local: false, Algorithm: pqc.AlgMLDSA44, PubKeyHex: hex.EncodeToString(extKP.PublicKey)},
							{ID: "local-2", Role: "emergency", Local: true, Algorithm: pqc.AlgMLDSA44, Path: &p1Copy},
						},
						Leaves: []PolicyLeafDescriptor{
							{ParticipantID: "local-0", ScriptHex: "0102"},
							{ParticipantID: "ext-1", ScriptHex: "03"},
							{ParticipantID: "local-2", ScriptHex: "0405"},
						},
					},
					ExpectedOutputHex: hex.EncodeToString(root3[:]),
				},
			},
		}
	}

	// 1. Marshal/Unmarshal valid round-trip & RecoverEntry on odd-leaf tree (leaf 2)
	validM := makeValidManifest()
	raw, err := MarshalManifest(validM)
	if err != nil {
		t.Fatalf("MarshalManifest(valid): %v", err)
	}
	parsed, err := UnmarshalManifest(raw)
	if err != nil {
		t.Fatalf("UnmarshalManifest(valid): %v", err)
	}

	recP2PQH, err := master.RecoverEntry(parsed, 0, 0)
	if err != nil {
		t.Fatalf("RecoverEntry(p2pqh): %v", err)
	}
	defer Zeroize(recP2PQH.KeyPair.PrivateKey)
	if recP2PQH.Address != addr0 || !bytes.Equal(recP2PQH.ScriptPubKey, spk0) {
		t.Fatal("recovered P2PQH mismatch")
	}

	recOddLeaf, err := master.RecoverEntry(parsed, 1, 2)
	if err != nil {
		t.Fatalf("RecoverEntry(odd policy leaf 2): %v", err)
	}
	defer Zeroize(recOddLeaf.KeyPair.PrivateKey)
	msg := []byte("policy-spend-digest")
	ctx := []byte("dogecoin-pq:v1")
	sig, err := pqc.Sign(recOddLeaf.KeyPair.Algorithm, recOddLeaf.KeyPair.PrivateKey, msg, ctx)
	if err != nil {
		t.Fatalf("pqc.Sign: %v", err)
	}
	if err := VerifyPolicyLeafSpend(recOddLeaf.PolicyRoot, PolicyLeafDomain, PolicyBranchDomain, recOddLeaf.KeyPair.Algorithm, recOddLeaf.KeyPair.PublicKey, recOddLeaf.SpendScript, recOddLeaf.MerkleProof, msg, sig, ctx); err != nil {
		t.Fatalf("VerifyPolicyLeafSpend(valid odd leaf): %v", err)
	}

	// VerifyPolicyLeafSpend negative checks
	if err := VerifyPolicyLeafSpend(recOddLeaf.PolicyRoot, "wrong-domain", PolicyBranchDomain, recOddLeaf.KeyPair.Algorithm, recOddLeaf.KeyPair.PublicKey, recOddLeaf.SpendScript, recOddLeaf.MerkleProof, msg, sig, ctx); !errors.Is(err, ErrPolicyProofInvalid) {
		t.Fatalf("VerifyPolicyLeafSpend(bad domain) err = %v", err)
	}
	if err := VerifyPolicyLeafSpend(recOddLeaf.PolicyRoot, PolicyLeafDomain, PolicyBranchDomain, recOddLeaf.KeyPair.Algorithm, recOddLeaf.KeyPair.PublicKey, recOddLeaf.SpendScript, make([][32]byte, 7), msg, sig, ctx); !errors.Is(err, ErrPolicyProofInvalid) {
		t.Fatalf("VerifyPolicyLeafSpend(proof too deep) err = %v", err)
	}
	if err := VerifyPolicyLeafSpend(recOddLeaf.PolicyRoot, PolicyLeafDomain, PolicyBranchDomain, pqc.AlgFNDSA512, recOddLeaf.KeyPair.PublicKey, recOddLeaf.SpendScript, recOddLeaf.MerkleProof, msg, sig, ctx); !errors.Is(err, ErrPolicyProofInvalid) {
		t.Fatalf("VerifyPolicyLeafSpend(bad alg) err = %v", err)
	}
	badRoot := recOddLeaf.PolicyRoot
	badRoot[0] ^= 0xff
	if err := VerifyPolicyLeafSpend(badRoot, PolicyLeafDomain, PolicyBranchDomain, recOddLeaf.KeyPair.Algorithm, recOddLeaf.KeyPair.PublicKey, recOddLeaf.SpendScript, recOddLeaf.MerkleProof, msg, sig, ctx); !errors.Is(err, ErrPolicyProofInvalid) {
		t.Fatalf("VerifyPolicyLeafSpend(bad root) err = %v", err)
	}
	badSig := bytes.Clone(sig)
	badSig[0] ^= 0x01
	if err := VerifyPolicyLeafSpend(recOddLeaf.PolicyRoot, PolicyLeafDomain, PolicyBranchDomain, recOddLeaf.KeyPair.Algorithm, recOddLeaf.KeyPair.PublicKey, recOddLeaf.SpendScript, recOddLeaf.MerkleProof, msg, badSig, ctx); !errors.Is(err, ErrPolicyProofInvalid) {
		t.Fatalf("VerifyPolicyLeafSpend(bad sig) err = %v", err)
	}

	// Single-leaf and empty computePolicyMerkleRootAndProof edge cases
	if _, _, err := computePolicyMerkleRootAndProof(PolicyBranchDomain, nil, 0); !errors.Is(err, ErrMissingPolicyMetadata) {
		t.Fatalf("computePolicyMerkleRootAndProof(empty) err = %v", err)
	}
	singleRoot, singleProof, err := computePolicyMerkleRootAndProof(PolicyBranchDomain, [][32]byte{leaf0}, 0)
	if err != nil || singleRoot != leaf0 || len(singleProof) != 0 {
		t.Fatalf("single-leaf merkle = (%x, len=%d, %v)", singleRoot, len(singleProof), err)
	}

	// 2. UnmarshalManifest strict JSON rejections
	if _, err := UnmarshalManifest(make([]byte, MaxManifestBytes+1)); !errors.Is(err, ErrManifestInvalid) {
		t.Fatalf("oversized manifest err = %v", err)
	}
	withUnknownField := strings.Replace(string(raw), `"version": 1,`, `"version": 1, "private_key_hex": "deadbeef",`, 1)
	if _, err := UnmarshalManifest([]byte(withUnknownField)); !errors.Is(err, ErrManifestInvalid) {
		t.Fatalf("unknown field manifest err = %v", err)
	}
	if _, err := UnmarshalManifest(append(bytes.Clone(raw), []byte(" {}")...)); !errors.Is(err, ErrManifestInvalid) {
		t.Fatalf("trailing JSON manifest err = %v", err)
	}

	// 3. BackupManifest.Validate exhaustive rejection matrix
	t.Run("validate_matrix", func(t *testing.T) {
		if err := (*BackupManifest)(nil).Validate(); !errors.Is(err, ErrManifestInvalid) {
			t.Fatalf("nil manifest err = %v", err)
		}
		if _, err := MarshalManifest(nil); !errors.Is(err, ErrManifestInvalid) {
			t.Fatalf("MarshalManifest(nil) err = %v", err)
		}

		cases := []struct {
			name   string
			mutate func(*BackupManifest)
			want   error
		}{
			{"bad_schema", func(m *BackupManifest) { m.Schema = "wrong" }, ErrManifestInvalid},
			{"bad_version", func(m *BackupManifest) { m.Version = 2 }, ErrManifestInvalid},
			{"bad_network", func(m *BackupManifest) { m.Network = "signet" }, ErrManifestInvalid},
			{"bad_fp_hex", func(m *BackupManifest) { m.MasterFingerprintHex = "abcd" }, ErrManifestInvalid},
			{"zero_gap", func(m *BackupManifest) { m.DiscoveryBounds.MaxAccountGap = 0 }, ErrManifestInvalid},
			{"huge_gap", func(m *BackupManifest) { m.DiscoveryBounds.MaxAddressGap = MaxDiscoveryGapLimit + 1 }, ErrManifestInvalid},
			{"no_accounts", func(m *BackupManifest) { m.Accounts = nil }, ErrManifestInvalid},
			{"dup_account", func(m *BackupManifest) { m.Accounts = append(m.Accounts, m.Accounts[0]) }, ErrManifestInvalid},
			{"bad_account_alg", func(m *BackupManifest) { m.Accounts[0].Algorithm = pqc.AlgFNDSA512 }, ErrManifestInvalid},
			{"bad_account_change", func(m *BackupManifest) { m.Accounts[0].Change = ChangeEmergency + 1 }, ErrManifestInvalid},
			{"no_entries", func(m *BackupManifest) { m.Entries = nil }, ErrManifestInvalid},
			{"unknown_kind", func(m *BackupManifest) { m.Entries[0].Kind = "unknown" }, ErrManifestInvalid},
			{"p2pqh_unregistered_path", func(m *BackupManifest) { m.Entries[0].Path.Account = 99 }, ErrManifestInvalid},
			{"p2pqh_bad_out_len", func(m *BackupManifest) { m.Entries[0].ExpectedOutputHex = "deadbeef" }, ErrManifestInvalid},
			{"p2pqh_bad_addr", func(m *BackupManifest) { m.Entries[0].ExpectedAddress = "bad-addr" }, ErrManifestInvalid},
			{"policy_nil", func(m *BackupManifest) { m.Entries[1].Policy = nil }, ErrMissingPolicyMetadata},
			{"policy_with_path", func(m *BackupManifest) { p := p0; m.Entries[1].Path = &p }, ErrManifestInvalid},
			{"policy_bad_domain", func(m *BackupManifest) { m.Entries[1].Policy.LeafDomain = "wrong" }, ErrMissingPolicyMetadata},
			{"policy_too_many_leaves", func(m *BackupManifest) {
				m.Entries[1].Policy.Leaves = make([]PolicyLeafDescriptor, MaxPolicyLeaves+1)
			}, ErrManifestInvalid},
			{"policy_dup_participant", func(m *BackupManifest) {
				m.Entries[1].Policy.Participants = append(m.Entries[1].Policy.Participants, m.Entries[1].Policy.Participants[0])
			}, ErrManifestInvalid},
			{"policy_local_with_pubkey", func(m *BackupManifest) {
				m.Entries[1].Policy.Participants[0].PubKeyHex = "aa"
			}, ErrMissingPolicyMetadata},
			{"policy_ext_bad_pubkey", func(m *BackupManifest) {
				m.Entries[1].Policy.Participants[1].PubKeyHex = "aa"
			}, ErrMissingPolicyMetadata},
			{"policy_unknown_leaf_part", func(m *BackupManifest) {
				m.Entries[1].Policy.Leaves[0].ParticipantID = "ghost"
			}, ErrMissingPolicyMetadata},
			{"policy_bad_script_hex", func(m *BackupManifest) {
				m.Entries[1].Policy.Leaves[0].ScriptHex = "zz"
			}, ErrManifestInvalid},
			{"policy_bad_root_len", func(m *BackupManifest) {
				m.Entries[1].ExpectedOutputHex = "abcd"
			}, ErrManifestInvalid},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				m := makeValidManifest()
				tc.mutate(m)
				if err := m.Validate(); !errors.Is(err, tc.want) {
					t.Fatalf("%s Validate() err = %v, want %v", tc.name, err, tc.want)
				}
			})
		}
	})

	// 4. RecoverEntry negative guards
	t.Run("recover_guards", func(t *testing.T) {
		if _, err := otherMaster.RecoverEntry(parsed, 0, 0); !errors.Is(err, ErrFingerprintMismatch) {
			t.Fatalf("wrong master err = %v, want ErrFingerprintMismatch", err)
		}
		if _, err := master.RecoverEntry(parsed, -1, 0); !errors.Is(err, ErrManifestInvalid) {
			t.Fatalf("negative entryIdx err = %v", err)
		}
		if _, err := master.RecoverEntry(parsed, 1, 99); !errors.Is(err, ErrMissingPolicyMetadata) {
			t.Fatalf("oob spendLeafIdx err = %v", err)
		}
		// Selecting non-local participant leaf (index 1 = ext-1) must fail
		if _, err := master.RecoverEntry(parsed, 1, 1); !errors.Is(err, ErrMissingPolicyMetadata) {
			t.Fatalf("non-local spend leaf err = %v", err)
		}
		// Tampered P2PQH expected output must fail with ErrRecoveredOutputMismatch
		tamperedP2PQH := makeValidManifest()
		badSPK := bytes.Clone(spk0)
		badSPK[35] ^= 0xff
		tamperedP2PQH.Entries[0].ExpectedOutputHex = hex.EncodeToString(badSPK)
		tamperedP2PQH.Entries[0].ExpectedAddress = ""
		if _, err := master.RecoverEntry(tamperedP2PQH, 0, 0); !errors.Is(err, ErrRecoveredOutputMismatch) {
			t.Fatalf("tampered P2PQH expected output err = %v", err)
		}
		// Tampered policy root must fail with ErrRecoveredOutputMismatch
		tamperedPolicy := makeValidManifest()
		tamperedRoot := root3
		tamperedRoot[0] ^= 0xff
		tamperedPolicy.Entries[1].ExpectedOutputHex = hex.EncodeToString(tamperedRoot[:])
		if _, err := master.RecoverEntry(tamperedPolicy, 1, 0); !errors.Is(err, ErrRecoveredOutputMismatch) {
			t.Fatalf("tampered policy root err = %v", err)
		}
	})
}
