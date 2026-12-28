package hd

import (
	"bytes"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"

	"github.com/dogecoinpq/dogecoin-pq/pkg/address"
	"github.com/dogecoinpq/dogecoin-pq/pkg/pqc"
	"github.com/dogecoinpq/dogecoin-pq/pkg/txv3"
)

const (
	ManifestSchema       = "dogecoin-pq/hd-backup-manifest/v1"
	ManifestVersion      = 1
	PolicyLeafDomain     = "dogecoin-pq:policy-leaf:v1"
	PolicyBranchDomain   = "dogecoin-pq:policy-branch:v1"
	MaxDiscoveryGapLimit = 10_000
	MaxPolicyLeaves      = 64
	MaxManifestBytes     = 1 << 20

	EntryKindP2PQH      = "p2pqh"
	EntryKindPolicyTree = "policy_tree"
)

var (
	ErrManifestInvalid         = errors.New("hd: invalid backup manifest")
	ErrFingerprintMismatch     = errors.New("hd: master fingerprint does not match backup manifest")
	ErrMissingPolicyMetadata   = errors.New("hd: missing policy tree, participant, or script metadata required for recovery")
	ErrRecoveredOutputMismatch = errors.New("hd: recovered output commitment does not match manifest expectation")
	ErrPolicyProofInvalid      = errors.New("hd: policy merkle proof or signature verification failed")
)

// DiscoveryBounds records the bounded scan limits required to rediscover used
// accounts and addresses during deterministic restore.
type DiscoveryBounds struct {
	MaxAccountGap uint32 `json:"max_account_gap"`
	MaxAddressGap uint32 `json:"max_address_gap"`
	MaxChangeGap  uint32 `json:"max_change_gap"`
}

// Validate checks that discovery bounds are non-zero and bounded.
func (b DiscoveryBounds) Validate() error {
	if b.MaxAccountGap == 0 || b.MaxAccountGap > MaxDiscoveryGapLimit ||
		b.MaxAddressGap == 0 || b.MaxAddressGap > MaxDiscoveryGapLimit ||
		b.MaxChangeGap == 0 || b.MaxChangeGap > MaxDiscoveryGapLimit {
		return fmt.Errorf("%w: discovery bounds must be in [1, %d]", ErrManifestInvalid, MaxDiscoveryGapLimit)
	}
	return nil
}

// AccountDescriptor records a derived account branch used by the wallet.
type AccountDescriptor struct {
	Algorithm pqc.AlgorithmID `json:"alg_id"`
	Account   uint32          `json:"account"`
	Change    uint32          `json:"change"`
}

// ParticipantDescriptor identifies a local seed-derived signer or an external
// co-signer participating in a Merkle spending policy. It never stores private keys.
type ParticipantDescriptor struct {
	ID        string          `json:"id"`
	Role      string          `json:"role"`
	Local     bool            `json:"local"`
	Algorithm pqc.AlgorithmID `json:"alg_id"`
	Path      *Path           `json:"path,omitempty"`       // Required when Local == true
	PubKeyHex string          `json:"pubkey_hex,omitempty"` // Required when Local == false
}

// PolicyLeafDescriptor describes one leaf of a Merkle spending policy tree.
type PolicyLeafDescriptor struct {
	ParticipantID string `json:"participant_id"`
	ScriptHex     string `json:"script_hex,omitempty"` // Optional leaf-specific spending condition / timelock script
}

// PolicyTreeManifest records the complete public spending policy tree required
// to reconstruct and spend a Merkle-committed PQ output.
type PolicyTreeManifest struct {
	LeafDomain   string                  `json:"leaf_domain"`
	BranchDomain string                  `json:"branch_domain"`
	Participants []ParticipantDescriptor `json:"participants"`
	Leaves       []PolicyLeafDescriptor  `json:"leaves"`
}

// ManifestEntry describes one recoverable output (single-key P2PQH or Merkle policy_tree).
type ManifestEntry struct {
	Label             string              `json:"label"`
	Kind              string              `json:"kind"` // "p2pqh" or "policy_tree"
	Path              *Path               `json:"path,omitempty"`
	Policy            *PolicyTreeManifest `json:"policy,omitempty"`
	ExpectedAddress   string              `json:"expected_address,omitempty"`
	ExpectedOutputHex string              `json:"expected_output_hex"` // 36B P2PQH scriptPubKey or 32B Merkle policy root
}

// BackupManifest is the public, versioned recovery metadata required alongside
// the DIP-PQ-0005 master seed to restore discovery bounds, multi-leaf spending
// policies, external co-signers, and custom scripts. It stores zero private keys.
type BackupManifest struct {
	Schema               string              `json:"schema"`
	Version              int                 `json:"version"`
	Network              address.Network     `json:"network"`
	MasterFingerprintHex string              `json:"master_fingerprint_hex"`
	DiscoveryBounds      DiscoveryBounds     `json:"discovery_bounds"`
	Accounts             []AccountDescriptor `json:"accounts"`
	Entries              []ManifestEntry     `json:"entries"`
}

// RecoveredEntry holds the restored keypair(s), verified output commitment,
// and (for policy_tree entries) the Merkle inclusion proof needed to spend.
type RecoveredEntry struct {
	Kind           string
	Address        string
	ScriptPubKey   []byte       // P2PQH 36-byte scriptPubKey (when Kind == "p2pqh")
	PolicyRoot     [32]byte     // 32-byte Merkle root (when Kind == "policy_tree")
	KeyPair        *pqc.KeyPair `json:"-"` // Recovered local signing keypair
	SpendLeafIndex int          // Local spendable leaf index (when Kind == "policy_tree")
	SpendScript    []byte       // Leaf spending condition script (when Kind == "policy_tree")
	MerkleProof    [][32]byte   // Sibling hashes from leaf to PolicyRoot
}

// Validate checks manifest schema, network, fingerprint syntax, discovery bounds,
// and structural completeness of every entry.
func (m *BackupManifest) Validate() error {
	if m == nil {
		return ErrManifestInvalid
	}
	if m.Schema != ManifestSchema || m.Version != ManifestVersion {
		return fmt.Errorf("%w: unsupported schema %q version %d", ErrManifestInvalid, m.Schema, m.Version)
	}
	if m.Network != address.Mainnet && m.Network != address.Testnet && m.Network != address.Regtest {
		return fmt.Errorf("%w: unsupported network %q", ErrManifestInvalid, m.Network)
	}
	fpBytes, err := hex.DecodeString(m.MasterFingerprintHex)
	if err != nil || len(fpBytes) != 4 {
		return fmt.Errorf("%w: master_fingerprint_hex must be 4 bytes", ErrManifestInvalid)
	}
	if err := m.DiscoveryBounds.Validate(); err != nil {
		return err
	}
	if len(m.Accounts) > 4096 || len(m.Entries) > 4096 {
		return ErrManifestInvalid
	}
	if len(m.Accounts) == 0 {
		return fmt.Errorf("%w: at least one account descriptor is required", ErrManifestInvalid)
	}
	branches := make(map[AccountDescriptor]bool)
	for i, acc := range m.Accounts {
		if branches[acc] {
			return ErrManifestInvalid
		}
		branches[acc] = true
		if _, err := pqc.SpecOf(acc.Algorithm); err != nil {
			return fmt.Errorf("%w: accounts[%d]: %v", ErrManifestInvalid, i, err)
		}
		if acc.Change > ChangeEmergency {
			return fmt.Errorf("%w: accounts[%d] change role %d invalid", ErrManifestInvalid, i, acc.Change)
		}
	}
	hasPath := func(p *Path) bool {
		return p != nil && p.Network == m.Network && branches[AccountDescriptor{Algorithm: p.Algorithm, Account: p.Account, Change: p.Change}]
	}
	if len(m.Entries) == 0 {
		return fmt.Errorf("%w: manifest contains no recovery entries", ErrManifestInvalid)
	}
	for i, e := range m.Entries {
		switch e.Kind {
		case EntryKindP2PQH:
			if !hasPath(e.Path) || e.Policy != nil {
				return fmt.Errorf("%w: entries[%d] requires a registered path and no policy", ErrManifestInvalid, i)
			}
			outBytes, err := hex.DecodeString(e.ExpectedOutputHex)
			if err != nil || len(outBytes) != 36 {
				return fmt.Errorf("%w: entries[%d] expected_output_hex must be 36-byte P2PQH scriptPubKey", ErrManifestInvalid, i)
			}
			alg, _, ok := txv3.ParseP2PQHScriptPubKey(outBytes)
			if !ok || alg != e.Path.Algorithm {
				return ErrManifestInvalid
			}
			if e.ExpectedAddress != "" {
				script, decoded, err := txv3.ScriptPubKeyFromAddress(e.ExpectedAddress)
				if err != nil || decoded.Network != m.Network || subtle.ConstantTimeCompare(script, outBytes) != 1 {
					return ErrManifestInvalid
				}
			}
		case EntryKindPolicyTree:
			if e.Policy == nil || len(e.Policy.Participants) == 0 || len(e.Policy.Leaves) == 0 {
				return fmt.Errorf("%w: entries[%d] policy_tree requires policy, participants, and leaves", ErrMissingPolicyMetadata, i)
			}
			if e.Path != nil || e.ExpectedAddress != "" || len(e.Policy.Participants) > MaxPolicyLeaves {
				return ErrManifestInvalid
			}
			if len(e.Policy.Leaves) > MaxPolicyLeaves {
				return fmt.Errorf("%w: entries[%d] leaves %d > %d", ErrManifestInvalid, i, len(e.Policy.Leaves), MaxPolicyLeaves)
			}
			if e.Policy.LeafDomain != PolicyLeafDomain || e.Policy.BranchDomain != PolicyBranchDomain {
				return fmt.Errorf("%w: entries[%d] unsupported policy domains", ErrMissingPolicyMetadata, i)
			}
			ids := make(map[string]bool)
			for _, part := range e.Policy.Participants {
				if part.ID == "" || ids[part.ID] {
					return ErrManifestInvalid
				}
				ids[part.ID] = true
				spec, err := pqc.SpecOf(part.Algorithm)
				if err != nil {
					return ErrManifestInvalid
				}
				if part.Local {
					if !hasPath(part.Path) || part.Path.Algorithm != part.Algorithm || part.PubKeyHex != "" {
						return ErrMissingPolicyMetadata
					}
				} else {
					if part.Path != nil || len(part.PubKeyHex) != 2*spec.PubKeyBytes {
						return ErrMissingPolicyMetadata
					}
					if _, err := hex.DecodeString(part.PubKeyHex); err != nil {
						return ErrMissingPolicyMetadata
					}
				}
			}
			for _, leaf := range e.Policy.Leaves {
				if !ids[leaf.ParticipantID] {
					return ErrMissingPolicyMetadata
				}
				if len(leaf.ScriptHex) > 20000 {
					return ErrManifestInvalid
				}
				if _, err := hex.DecodeString(leaf.ScriptHex); err != nil {
					return ErrManifestInvalid
				}
			}
			outBytes, err := hex.DecodeString(e.ExpectedOutputHex)
			if err != nil || len(outBytes) != 32 {
				return fmt.Errorf("%w: entries[%d] expected_output_hex must be 32-byte Merkle root", ErrManifestInvalid, i)
			}
		default:
			return fmt.Errorf("%w: entries[%d] unknown kind %q", ErrManifestInvalid, i, e.Kind)
		}
	}
	return nil
}

// MarshalManifest encodes manifest as canonical indented JSON after validation.
func MarshalManifest(manifest *BackupManifest) ([]byte, error) {
	if err := manifest.Validate(); err != nil {
		return nil, err
	}
	raw, err := json.MarshalIndent(manifest, "", "  ")
	if len(raw) > MaxManifestBytes {
		return nil, ErrManifestInvalid
	}
	return raw, err
}

// UnmarshalManifest strictly parses a JSON BackupManifest, rejecting unknown
// fields (such as accidental private-key fields), trailing JSON tokens, and
// invalid manifest metadata.
func UnmarshalManifest(raw []byte) (*BackupManifest, error) {
	if len(raw) > MaxManifestBytes {
		return nil, ErrManifestInvalid
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	var m BackupManifest
	if err := dec.Decode(&m); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrManifestInvalid, err)
	}
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		return nil, fmt.Errorf("%w: unexpected trailing JSON data", ErrManifestInvalid)
	}
	if err := m.Validate(); err != nil {
		return nil, err
	}
	return &m, nil
}

// RecoverEntry restores entryIdx from master + manifest, verifies that the
// reconstructed output commitment matches manifest.Entries[entryIdx], and
// returns the spendable keypair and (for policy_tree entries) Merkle proof.
// For policy_tree entries, spendLeafIdx selects which local leaf keypair and
// inclusion proof to return.
func (m *Master) RecoverEntry(manifest *BackupManifest, entryIdx int, spendLeafIdx int) (*RecoveredEntry, error) {
	fp, err := m.Fingerprint()
	if err != nil {
		return nil, err
	}
	if err := manifest.Validate(); err != nil {
		return nil, err
	}
	wantFP, err := hex.DecodeString(manifest.MasterFingerprintHex)
	if err != nil || len(wantFP) != 4 || subtle.ConstantTimeCompare(fp[:], wantFP) != 1 {
		return nil, ErrFingerprintMismatch
	}
	if entryIdx < 0 || entryIdx >= len(manifest.Entries) {
		return nil, fmt.Errorf("%w: entry index %d out of range", ErrManifestInvalid, entryIdx)
	}

	entry := manifest.Entries[entryIdx]
	switch entry.Kind {
	case EntryKindP2PQH:
		addr, kp, err := m.DeriveP2PQHAddress(*entry.Path)
		if err != nil {
			return nil, err
		}
		pkHash, err := address.PubKeyHash(kp.Algorithm, kp.PublicKey)
		if err != nil {
			Zeroize(kp.PrivateKey)
			return nil, err
		}
		spk, err := txv3.P2PQHScriptPubKey(kp.Algorithm, pkHash)
		if err != nil {
			Zeroize(kp.PrivateKey)
			return nil, err
		}
		wantSpk, _ := hex.DecodeString(entry.ExpectedOutputHex)
		if subtle.ConstantTimeCompare(spk, wantSpk) != 1 {
			Zeroize(kp.PrivateKey)
			return nil, ErrRecoveredOutputMismatch
		}
		if entry.ExpectedAddress != "" {
			decoded, err := address.DecodeP2PQH(entry.ExpectedAddress)
			if err != nil || decoded.Network != manifest.Network || decoded.Algorithm != kp.Algorithm || !decoded.MatchesPublicKey(kp.PublicKey) {
				Zeroize(kp.PrivateKey)
				return nil, ErrRecoveredOutputMismatch
			}
		}
		return &RecoveredEntry{
			Kind:         EntryKindP2PQH,
			Address:      addr,
			ScriptPubKey: spk,
			KeyPair:      kp,
		}, nil

	case EntryKindPolicyTree:
		pol := entry.Policy
		if spendLeafIdx < 0 || spendLeafIdx >= len(pol.Leaves) {
			return nil, fmt.Errorf("%w: spend leaf index %d out of range", ErrMissingPolicyMetadata, spendLeafIdx)
		}

		// Index participants and resolve every public key (local via seed, external via manifest).
		partPubs := make(map[string][]byte, len(pol.Participants))
		partAlgs := make(map[string]pqc.AlgorithmID, len(pol.Participants))
		localKeys := make(map[string]*pqc.KeyPair)
		cleanupKeys := func() {
			for _, kp := range localKeys {
				Zeroize(kp.PrivateKey)
			}
		}

		for _, p := range pol.Participants {
			if p.ID == "" {
				cleanupKeys()
				return nil, fmt.Errorf("%w: participant missing id", ErrMissingPolicyMetadata)
			}
			if _, dup := partPubs[p.ID]; dup {
				cleanupKeys()
				return nil, fmt.Errorf("%w: duplicate participant id %q", ErrManifestInvalid, p.ID)
			}
			spec, err := pqc.SpecOf(p.Algorithm)
			if err != nil {
				cleanupKeys()
				return nil, fmt.Errorf("%w: participant %q: %v", ErrManifestInvalid, p.ID, err)
			}
			if p.Local {
				if p.Path == nil {
					cleanupKeys()
					return nil, fmt.Errorf("%w: local participant %q missing derivation path", ErrMissingPolicyMetadata, p.ID)
				}
				if p.Path.Network != manifest.Network || p.Path.Algorithm != p.Algorithm {
					cleanupKeys()
					return nil, fmt.Errorf("%w: local participant %q path/algorithm mismatch", ErrManifestInvalid, p.ID)
				}
				kp, err := m.DeriveKeyPair(*p.Path)
				if err != nil {
					cleanupKeys()
					return nil, err
				}
				localKeys[p.ID] = kp
				partPubs[p.ID] = kp.PublicKey
				partAlgs[p.ID] = p.Algorithm
			} else {
				if p.PubKeyHex == "" {
					cleanupKeys()
					return nil, fmt.Errorf("%w: external participant %q missing pubkey_hex", ErrMissingPolicyMetadata, p.ID)
				}
				pk, err := hex.DecodeString(p.PubKeyHex)
				if err != nil || len(pk) != spec.PubKeyBytes {
					cleanupKeys()
					return nil, fmt.Errorf("%w: external participant %q invalid pubkey length", ErrMissingPolicyMetadata, p.ID)
				}
				partPubs[p.ID] = pk
				partAlgs[p.ID] = p.Algorithm
			}
		}

		leafDigests := make([][32]byte, len(pol.Leaves))
		var spendScript []byte
		var spendKP *pqc.KeyPair
		for i, leaf := range pol.Leaves {
			pub, ok := partPubs[leaf.ParticipantID]
			if !ok {
				cleanupKeys()
				return nil, fmt.Errorf("%w: leaf %d references unknown participant %q", ErrMissingPolicyMetadata, i, leaf.ParticipantID)
			}
			script, err := hex.DecodeString(leaf.ScriptHex)
			if err != nil {
				cleanupKeys()
				return nil, fmt.Errorf("%w: leaf %d invalid script_hex", ErrManifestInvalid, i)
			}
			leafDigests[i] = ComputePolicyLeafHash(pol.LeafDomain, partAlgs[leaf.ParticipantID], pub, script)
			if i == spendLeafIdx {
				kp, isLocal := localKeys[leaf.ParticipantID]
				if !isLocal {
					cleanupKeys()
					return nil, fmt.Errorf("%w: selected spend leaf %d belongs to non-local participant %q", ErrMissingPolicyMetadata, i, leaf.ParticipantID)
				}
				spendKP = kp
				spendScript = script
			}
		}

		root, proof, err := computePolicyMerkleRootAndProof(pol.BranchDomain, leafDigests, spendLeafIdx)
		if err != nil {
			cleanupKeys()
			return nil, err
		}
		wantRoot, _ := hex.DecodeString(entry.ExpectedOutputHex)
		if subtle.ConstantTimeCompare(root[:], wantRoot) != 1 {
			cleanupKeys()
			return nil, ErrRecoveredOutputMismatch
		}

		// Zeroize any non-selected local keys before returning.
		for id, kp := range localKeys {
			if id != pol.Leaves[spendLeafIdx].ParticipantID {
				Zeroize(kp.PrivateKey)
			}
		}

		return &RecoveredEntry{
			Kind:           EntryKindPolicyTree,
			PolicyRoot:     root,
			KeyPair:        spendKP,
			SpendLeafIndex: spendLeafIdx,
			SpendScript:    spendScript,
			MerkleProof:    proof,
		}, nil

	default:
		return nil, ErrManifestInvalid
	}
}

// ComputePolicyLeafHash computes a domain-separated 32-byte digest committing to
// (leafDomain, algID, pubKey, script).
func ComputePolicyLeafHash(leafDomain string, alg pqc.AlgorithmID, pubKey, script []byte) [32]byte {
	h := sha256.New()
	h.Write([]byte(leafDomain))
	h.Write([]byte{0x00, byte(alg)})
	var lenBuf [4]byte
	binary.BigEndian.PutUint32(lenBuf[:], uint32(len(pubKey)))
	h.Write(lenBuf[:])
	h.Write(pubKey)
	binary.BigEndian.PutUint32(lenBuf[:], uint32(len(script)))
	h.Write(lenBuf[:])
	h.Write(script)
	var out [32]byte
	copy(out[:], h.Sum(nil))
	return out
}

// ComputePolicyBranchHash hashes two child nodes in lexicographic order under branchDomain.
func ComputePolicyBranchHash(branchDomain string, a, b [32]byte) [32]byte {
	if bytes.Compare(a[:], b[:]) > 0 {
		a, b = b, a
	}
	h := sha256.New()
	h.Write([]byte(branchDomain))
	h.Write([]byte{0x00})
	h.Write(a[:])
	h.Write(b[:])
	var out [32]byte
	copy(out[:], h.Sum(nil))
	return out
}

// VerifyPolicyLeafSpend checks inclusion and one signature. It never executes
// a leaf script, checks a timelock or establishes transaction validity.
func VerifyPolicyLeafSpend(expectedRoot [32]byte, leafDomain, branchDomain string, alg pqc.AlgorithmID, pubKey, script []byte, proof [][32]byte, msg, sig, ctx []byte) error {
	// 64 leaves imply at most six sibling hashes in the v1 tree.
	if leafDomain != PolicyLeafDomain || branchDomain != PolicyBranchDomain || len(proof) > 6 || len(script) > 10000 {
		return ErrPolicyProofInvalid
	}
	spec, err := pqc.SpecOf(alg)
	if err != nil || len(pubKey) != spec.PubKeyBytes || len(sig) != spec.SigBytes {
		return ErrPolicyProofInvalid
	}
	cur := ComputePolicyLeafHash(leafDomain, alg, pubKey, script)
	for _, sibling := range proof {
		cur = ComputePolicyBranchHash(branchDomain, cur, sibling)
	}
	if subtle.ConstantTimeCompare(cur[:], expectedRoot[:]) != 1 {
		return fmt.Errorf("%w: merkle root mismatch", ErrPolicyProofInvalid)
	}
	ok, err := pqc.Verify(alg, pubKey, msg, sig, ctx)
	if err != nil || !ok {
		return fmt.Errorf("%w: signature invalid (%v)", ErrPolicyProofInvalid, err)
	}
	return nil
}

func computePolicyMerkleRootAndProof(branchDomain string, leaves [][32]byte, targetIdx int) ([32]byte, [][32]byte, error) {
	if len(leaves) == 0 || targetIdx < 0 || targetIdx >= len(leaves) {
		return [32]byte{}, nil, ErrMissingPolicyMetadata
	}
	level := make([][32]byte, len(leaves))
	copy(level, leaves)
	idx := targetIdx
	var proof [][32]byte

	for len(level) > 1 {
		nextLen := (len(level) + 1) / 2
		next := make([][32]byte, 0, nextLen)
		for i := 0; i < len(level); i += 2 {
			left := level[i]
			if i+1 >= len(level) {
				// Promote odd node cleanly without fabricating a duplicate sibling.
				next = append(next, left)
				continue
			}
			right := level[i+1]
			if idx == i {
				proof = append(proof, right)
			} else if idx == i+1 {
				proof = append(proof, left)
			}
			next = append(next, ComputePolicyBranchHash(branchDomain, left, right))
		}
		idx /= 2
		level = next
	}
	return level[0], proof, nil
}
