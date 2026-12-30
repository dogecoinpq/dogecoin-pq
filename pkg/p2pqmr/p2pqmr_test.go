package p2pqmr

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/dogecoinpq/dogecoin-pq/pkg/address"
	"github.com/dogecoinpq/dogecoin-pq/pkg/pqc"
)

func mustHex32(t *testing.T, s string) [32]byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil || len(b) != 32 {
		t.Fatalf("expected 32-byte hex, got %q (%v)", s, err)
	}
	var out [32]byte
	copy(out[:], b)
	return out
}

func TestDualAssumptionVaultLifecycle(t *testing.T) {
	// Leaf 0: Hybrid 0x11 daily spending path (immediate, lock=0)
	// Leaf 1: SLH-DSA-SHA2-128s pure hash-only emergency fallback (43,200 blocks ~30d)
	kpHybrid, err := pqc.GenerateKey(pqc.AlgHybridSecp256k1MLDSA44)
	if err != nil {
		t.Fatalf("GenerateKey hybrid: %v", err)
	}
	kpSLH, err := pqc.GenerateKey(pqc.AlgSLHDSASHA2128s)
	if err != nil {
		t.Fatalf("GenerateKey slhdsa: %v", err)
	}

	leafDaily, err := NewKeyLeaf(kpHybrid.Algorithm, kpHybrid.PublicKey, 0)
	if err != nil {
		t.Fatalf("NewKeyLeaf daily: %v", err)
	}
	leafEmergency, err := NewKeyLeaf(kpSLH.Algorithm, kpSLH.PublicKey, 43200)
	if err != nil {
		t.Fatalf("NewKeyLeaf emergency: %v", err)
	}

	tree, err := BuildTree([]Leaf{leafDaily, leafEmergency})
	if err != nil {
		t.Fatalf("BuildTree: %v", err)
	}
	if tree.Depth() != 1 {
		t.Fatalf("Depth = %d, want 1", tree.Depth())
	}

	// Bech32m address round-trip & isolation from P2PQH v0
	addr, err := EncodeAddress(address.Mainnet, tree.Root())
	if err != nil {
		t.Fatalf("EncodeAddress: %v", err)
	}
	dec, err := DecodeAddress(addr)
	if err != nil {
		t.Fatalf("DecodeAddress: %v", err)
	}
	if dec.Network != address.Mainnet || dec.Version != AddressVersion1 || dec.MerkleRoot != tree.Root() {
		t.Fatalf("decoded address mismatch: %+v", dec)
	}
	// P2PQH (v0) decoder MUST reject P2PQMR (v1) addresses
	if _, err := address.DecodeP2PQH(addr); err == nil {
		t.Fatalf("address.DecodeP2PQH unexpectedly accepted P2PQMR v1 address %q", addr)
	}
	// Candidate scriptPubKey round-trip
	spk := ScriptPubKey(tree.Root())
	parsedRoot, err := ParseScriptPubKey(spk)
	if err != nil || parsedRoot != tree.Root() {
		t.Fatalf("ParseScriptPubKey = (%x, %v), want %x", parsedRoot, err, tree.Root())
	}

	sighash := sha256.Sum256([]byte("dogecoin-pq p2pqmr vault spend sighash"))

	// 1. Daily Hybrid 0x11 spend succeeds immediately at age=0
	dailySpend, err := SignSpend(tree, 0, kpHybrid, sighash, address.Mainnet)
	if err != nil {
		t.Fatalf("SignSpend daily: %v", err)
	}
	if err := VerifySpend(tree.Root(), dailySpend, sighash, address.Mainnet, 0); err != nil {
		t.Fatalf("VerifySpend daily: %v", err)
	}

	// Cross-network replay must fail
	if err := VerifySpend(tree.Root(), dailySpend, sighash, address.Testnet, 0); !errors.Is(err, ErrSignatureInvalid) {
		t.Fatalf("cross-network verify err = %v, want ErrSignatureInvalid", err)
	}

	// Cross-tree replay (different Merkle root) must fail
	otherRoot := tree.Root()
	otherRoot[0] ^= 0xff
	if err := VerifySpend(otherRoot, dailySpend, sighash, address.Mainnet, 0); !errors.Is(err, ErrInvalidProof) {
		t.Fatalf("cross-tree verify err = %v, want ErrInvalidProof", err)
	}

	// 2. Emergency SLH-DSA-128s spend MUST be rejected before 43,200 blocks
	emergSpend, err := SignSpend(tree, 1, kpSLH, sighash, address.Mainnet)
	if err != nil {
		t.Fatalf("SignSpend emergency: %v", err)
	}
	if err := VerifySpend(tree.Root(), emergSpend, sighash, address.Mainnet, 43199); !errors.Is(err, ErrRelativeLockActive) {
		t.Fatalf("premature emergency spend err = %v, want ErrRelativeLockActive", err)
	}
	// At age >= 43,200 blocks, pure hash-only recovery succeeds
	if err := VerifySpend(tree.Root(), emergSpend, sighash, address.Mainnet, 43200); err != nil {
		t.Fatalf("mature emergency spend failed: %v", err)
	}

	// Tampered relative locktime in leaf breaks Merkle inclusion proof
	tampered := *emergSpend
	tampered.Leaf.RelativeLockBlocks = 0
	if err := VerifySpend(tree.Root(), &tampered, sighash, address.Mainnet, 0); !errors.Is(err, ErrInvalidProof) {
		t.Fatalf("tampered relative lock err = %v, want ErrInvalidProof", err)
	}
}

func TestTreeEdgeCasesAndRejectionBounds(t *testing.T) {
	// Empty tree rejected
	if _, err := BuildTree(nil); !errors.Is(err, ErrEmptyTree) {
		t.Fatalf("empty tree err = %v, want ErrEmptyTree", err)
	}

	// Duplicate leaf rejected
	l0 := Leaf{Version: LeafVersion0, AlgID: pqc.AlgMLDSA44, RelativeLockBlocks: 0, PubKeyHash: [32]byte{1}}
	if _, err := BuildTree([]Leaf{l0, l0}); !errors.Is(err, ErrDuplicateLeaf) {
		t.Fatalf("duplicate leaf err = %v, want ErrDuplicateLeaf", err)
	}

	// Unsupported leaf version rejected
	badVer := Leaf{Version: 0x01, AlgID: pqc.AlgMLDSA44, PubKeyHash: [32]byte{2}}
	if _, err := BuildTree([]Leaf{badVer}); !errors.Is(err, ErrUnsupportedLeafVer) {
		t.Fatalf("bad leaf version err = %v, want ErrUnsupportedLeafVer", err)
	}

	// Single-leaf tree: depth 0, empty sibling proof, root == leafHash
	single, err := BuildTree([]Leaf{l0})
	if err != nil {
		t.Fatalf("single leaf tree: %v", err)
	}
	if single.Depth() != 0 {
		t.Fatalf("single leaf depth = %d, want 0", single.Depth())
	}
	p0, err := single.ProofFor(0)
	if err != nil || len(p0.Siblings) != 0 {
		t.Fatalf("single leaf proof = (%d sibs, %v), want (0, nil)", len(p0.Siblings), err)
	}
	if err := VerifyInclusion(single.Root(), l0, p0); err != nil {
		t.Fatalf("single leaf VerifyInclusion: %v", err)
	}

	// Five-leaf tree verifies odd-node promotion across multiple levels
	leaves := make([]Leaf, 5)
	for i := range leaves {
		leaves[i] = Leaf{Version: LeafVersion0, AlgID: pqc.AlgMLDSA44, RelativeLockBlocks: uint32(i), PubKeyHash: [32]byte{byte(i + 1)}}
	}
	t5, err := BuildTree(leaves)
	if err != nil {
		t.Fatalf("BuildTree(5): %v", err)
	}
	for i, l := range leaves {
		pr, err := t5.ProofFor(i)
		if err != nil {
			t.Fatalf("ProofFor(%d): %v", i, err)
		}
		if err := VerifyInclusion(t5.Root(), l, pr); err != nil {
			t.Fatalf("VerifyInclusion(%d): %v", i, err)
		}
	}
	// Leaf 4 (the promoted odd trailing node) only needs 1 sibling at the top level
	p4, _ := t5.ProofFor(4)
	if len(p4.Siblings) != 1 {
		t.Fatalf("5-leaf odd-promoted leaf 4 proof len = %d, want 1", len(p4.Siblings))
	}

	// Proof exceeding MaxTreeDepth rejected
	overDeep := Proof{Siblings: make([][32]byte, MaxTreeDepth+1)}
	if err := VerifyInclusion(single.Root(), l0, overDeep); !errors.Is(err, ErrTreeTooDeep) {
		t.Fatalf("over-deep proof err = %v, want ErrTreeTooDeep", err)
	}

	// Verify scriptPubKey rejects wrong prefix/length
	if _, err := ParseScriptPubKey([]byte{0x00, 0x22, 0x00}); !errors.Is(err, ErrInvalidScript) {
		t.Fatalf("bad script err = %v, want ErrInvalidScript", err)
	}
}

func TestP2PQMRCrossLanguageVectors(t *testing.T) {
	path := filepath.Join("..", "..", "vectors", "p2pqmr_v1.json")
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	var vf struct {
		Schema    string `json:"schema"`
		LeafTag   string `json:"leaf_tag"`
		BranchTag string `json:"branch_tag"`
		Trees     []struct {
			Name    string `json:"name"`
			Network string `json:"network"`
			Leaves  []struct {
				Version            byte   `json:"version"`
				AlgID              byte   `json:"alg_id"`
				RelativeLockBlocks uint32 `json:"relative_lock_blocks"`
				PubKeyHashHex      string `json:"pubkey_hash_hex"`
			} `json:"leaves"`
			LeafHashesHex   []string   `json:"leaf_hashes_hex"`
			MerkleRootHex   string     `json:"merkle_root_hex"`
			Address         string     `json:"address"`
			ScriptPubKeyHex string     `json:"script_pubkey_hex"`
			Proofs          [][]string `json:"proofs"`
		} `json:"trees"`
		InvalidAddresses []struct {
			Name    string `json:"name"`
			Address string `json:"address"`
			Reason  string `json:"reason"`
		} `json:"invalid_addresses"`
	}
	if err := json.Unmarshal(raw, &vf); err != nil {
		t.Fatalf("unmarshal vectors: %v", err)
	}
	if vf.LeafTag != LeafTag || vf.BranchTag != BranchTag {
		t.Fatalf("tag mismatch: leaf=%q branch=%q", vf.LeafTag, vf.BranchTag)
	}

	for _, tc := range vf.Trees {
		t.Run("tree/"+tc.Name, func(t *testing.T) {
			leaves := make([]Leaf, len(tc.Leaves))
			for i, jl := range tc.Leaves {
				leaves[i] = Leaf{
					Version:            jl.Version,
					AlgID:              pqc.AlgorithmID(jl.AlgID),
					RelativeLockBlocks: jl.RelativeLockBlocks,
					PubKeyHash:         mustHex32(t, jl.PubKeyHashHex),
				}
				lh, err := leaves[i].Hash()
				if err != nil {
					t.Fatalf("leaf %d hash: %v", i, err)
				}
				if hex.EncodeToString(lh[:]) != tc.LeafHashesHex[i] {
					t.Fatalf("leaf %d hash = %x, want %s", i, lh, tc.LeafHashesHex[i])
				}
			}
			tree, err := BuildTree(leaves)
			if err != nil {
				t.Fatalf("BuildTree: %v", err)
			}
			wantRoot := mustHex32(t, tc.MerkleRootHex)
			if tree.Root() != wantRoot {
				t.Fatalf("root = %x, want %x", tree.Root(), wantRoot)
			}
			gotAddr, err := EncodeAddress(address.Network(tc.Network), tree.Root())
			if err != nil || gotAddr != tc.Address {
				t.Fatalf("EncodeAddress = (%q, %v), want %q", gotAddr, err, tc.Address)
			}
			gotSPK := ScriptPubKey(tree.Root())
			if hex.EncodeToString(gotSPK) != tc.ScriptPubKeyHex {
				t.Fatalf("scriptPubKey = %x, want %s", gotSPK, tc.ScriptPubKeyHex)
			}
			for i, wantSibs := range tc.Proofs {
				pr, err := tree.ProofFor(i)
				if err != nil {
					t.Fatalf("ProofFor(%d): %v", i, err)
				}
				if len(pr.Siblings) != len(wantSibs) {
					t.Fatalf("leaf %d proof len = %d, want %d", i, len(pr.Siblings), len(wantSibs))
				}
				for j, ws := range wantSibs {
					if pr.Siblings[j] != mustHex32(t, ws) {
						t.Fatalf("leaf %d sibling %d mismatch: %x != %s", i, j, pr.Siblings[j], ws)
					}
				}
				if err := VerifyInclusion(wantRoot, leaves[i], pr); err != nil {
					t.Fatalf("VerifyInclusion(%d): %v", i, err)
				}
			}
		})
	}

	for _, bad := range vf.InvalidAddresses {
		t.Run("invalid_addr/"+bad.Name, func(t *testing.T) {
			if dec, err := DecodeAddress(bad.Address); err == nil {
				t.Fatalf("expected error (%s) for %q, got %+v", bad.Reason, bad.Address, dec)
			}
		})
	}
}
