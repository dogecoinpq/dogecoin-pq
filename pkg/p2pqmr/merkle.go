// Package p2pqmr implements the scoped DIP-PQ-0004 Pay-to-Post-Quantum-Merkle-Root
// (version = 0x01) output commitment tree, Bech32m address codec, sorted-branch
// inclusion proofs, and offline spend-proof verification.
//
// Inspired by Bitcoin BIP-360 (P2MR), P2PQMR eliminates any exposed key-path and
// lets a single 256-bit Merkle root commit to multiple independent PQ algorithms
// (e.g. Hybrid 0x11 daily path + SLH-DSA-SHA2-128s hash-only emergency fallback).
//
// Scope boundary: Verification checks caller-supplied digests and relative block
// ages offline. It does not inspect chain state, UTXO sets, or enforce consensus.
package p2pqmr

import (
	"bytes"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/binary"
	"errors"
	"fmt"
	"strings"

	"github.com/dogecoinpq/dogecoin-pq/pkg/address"
	"github.com/dogecoinpq/dogecoin-pq/pkg/pqc"
)

const (
	// AddressVersion1 identifies P2PQMR payloads (33 bytes: [0x01 || merkle_root(32B)]).
	AddressVersion1 byte = 0x01
	// LeafVersion0 identifies a standard single/hybrid PQ public-key leaf.
	LeafVersion0 byte = 0x00
	// MaxTreeDepth caps Merkle proof depth to 16 levels (up to 65,536 leaves, <= 512 B proof).
	MaxTreeDepth = 16

	LeafTag          = "dogecoin-pq:p2pqmr-leaf:v1"
	BranchTag        = "dogecoin-pq:p2pqmr-branch:v1"
	SpendDomain      = "dogecoin-pq:p2pqmr-spend:v1"
	bech32mConst     = 0x2bc830a3
	bech32mCharset   = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"
	maxBech32mLength = 90
)

var (
	leafTagHash   = sha256.Sum256([]byte(LeafTag))
	branchTagHash = sha256.Sum256([]byte(BranchTag))

	ErrEmptyTree          = errors.New("p2pqmr: merkle tree requires at least one leaf")
	ErrTreeTooDeep        = errors.New("p2pqmr: merkle tree or proof exceeds MaxTreeDepth")
	ErrDuplicateLeaf      = errors.New("p2pqmr: duplicate leaf hash in tree")
	ErrUnsupportedLeafVer = errors.New("p2pqmr: unsupported leaf version")
	ErrLeafIndexOutOfRng  = errors.New("p2pqmr: leaf index out of range")
	ErrInvalidProof       = errors.New("p2pqmr: merkle inclusion proof failed")
	ErrInvalidAddress     = errors.New("p2pqmr: invalid bech32m P2PQMR address")
	ErrInvalidChecksum    = errors.New("p2pqmr: invalid bech32m checksum")
	ErrInvalidScript      = errors.New("p2pqmr: invalid candidate P2PQMR scriptPubKey")
	ErrRelativeLockActive = errors.New("p2pqmr: relative locktime blocks not yet satisfied")
	ErrPubKeyMismatch     = errors.New("p2pqmr: public key does not match leaf commitment")
	ErrSignatureInvalid   = errors.New("p2pqmr: spend proof signature verification failed")
)

// Leaf represents one spending path committed inside a P2PQMR Merkle tree.
type Leaf struct {
	Version            byte            `json:"version"`
	AlgID              pqc.AlgorithmID `json:"alg_id"`
	RelativeLockBlocks uint32          `json:"relative_lock_blocks"`
	PubKeyHash         [32]byte        `json:"pubkey_hash"`
}

// NewKeyLeaf constructs a validated LeafVersion0 leaf from a public key and optional
// relative confirmation locktime (in blocks; 0 means immediately spendable).
func NewKeyLeaf(alg pqc.AlgorithmID, pubKey []byte, relativeLockBlocks uint32) (Leaf, error) {
	spec, err := pqc.SpecOf(alg)
	if err != nil {
		return Leaf{}, err
	}
	if len(pubKey) != spec.PubKeyBytes {
		return Leaf{}, fmt.Errorf("%w: got %d bytes, want %d for %s", pqc.ErrInvalidKeySize, len(pubKey), spec.PubKeyBytes, spec.Name)
	}
	pkHash, err := address.PubKeyHash(alg, pubKey)
	if err != nil {
		return Leaf{}, err
	}
	return Leaf{
		Version:            LeafVersion0,
		AlgID:              alg,
		RelativeLockBlocks: relativeLockBlocks,
		PubKeyHash:         pkHash,
	}, nil
}

// Validate checks leaf version and algorithm validity.
func (l Leaf) Validate() error {
	if l.Version != LeafVersion0 {
		return fmt.Errorf("%w: 0x%02x", ErrUnsupportedLeafVer, l.Version)
	}
	if _, err := pqc.SpecOf(l.AlgID); err != nil {
		return err
	}
	return nil
}

// Hash computes the DIP-PQ-0004 §2.1 domain-separated tagged leaf hash.
func (l Leaf) Hash() ([32]byte, error) {
	if err := l.Validate(); err != nil {
		return [32]byte{}, err
	}
	h := sha256.New()
	h.Write(leafTagHash[:])
	h.Write(leafTagHash[:])
	h.Write([]byte{l.Version, byte(l.AlgID)})
	var lockBuf [4]byte
	binary.LittleEndian.PutUint32(lockBuf[:], l.RelativeLockBlocks)
	h.Write(lockBuf[:])
	h.Write(l.PubKeyHash[:])
	var out [32]byte
	copy(out[:], h.Sum(nil))
	return out, nil
}

// BranchHash computes the DIP-PQ-0004 §2.2 lexicographically sorted tagged branch hash.
func BranchHash(a, b [32]byte) [32]byte {
	left, right := a, b
	if bytes.Compare(left[:], right[:]) > 0 {
		left, right = right, left
	}
	h := sha256.New()
	h.Write(branchTagHash[:])
	h.Write(branchTagHash[:])
	h.Write(left[:])
	h.Write(right[:])
	var out [32]byte
	copy(out[:], h.Sum(nil))
	return out
}

// Tree is an immutable DIP-PQ-0004 Merkle commitment tree using odd-node promotion
// (no self-duplication of trailing odd nodes).
type Tree struct {
	leaves []Leaf
	levels [][][32]byte // levels[0] = leaf hashes; levels[len-1][0] = root
}

// BuildTree builds a validated P2PQMR Merkle tree over leaves.
func BuildTree(leaves []Leaf) (*Tree, error) {
	if len(leaves) == 0 {
		return nil, ErrEmptyTree
	}
	if len(leaves) > (1 << MaxTreeDepth) {
		return nil, fmt.Errorf("%w: %d leaves exceeds %d", ErrTreeTooDeep, len(leaves), 1<<MaxTreeDepth)
	}
	seen := make(map[[32]byte]struct{}, len(leaves))
	level0 := make([][32]byte, len(leaves))
	leavesCopy := make([]Leaf, len(leaves))
	for i, leaf := range leaves {
		lh, err := leaf.Hash()
		if err != nil {
			return nil, err
		}
		if _, dup := seen[lh]; dup {
			return nil, ErrDuplicateLeaf
		}
		seen[lh] = struct{}{}
		level0[i] = lh
		leavesCopy[i] = leaf
	}

	levels := [][][32]byte{level0}
	cur := level0
	for len(cur) > 1 {
		next := make([][32]byte, 0, (len(cur)+1)/2)
		for i := 0; i < len(cur); i += 2 {
			if i+1 < len(cur) {
				next = append(next, BranchHash(cur[i], cur[i+1]))
			} else {
				// Odd-node promotion without self-duplication (DIP-PQ-0004 §2.2).
				next = append(next, cur[i])
			}
		}
		levels = append(levels, next)
		cur = next
	}
	if len(levels)-1 > MaxTreeDepth {
		return nil, ErrTreeTooDeep
	}
	return &Tree{leaves: leavesCopy, levels: levels}, nil
}

// Root returns the 32-byte Merkle root commitment.
func (t *Tree) Root() [32]byte {
	top := t.levels[len(t.levels)-1]
	return top[0]
}

// Depth returns the number of hashing levels from leaves to root (0 for a single-leaf tree).
func (t *Tree) Depth() int {
	return len(t.levels) - 1
}

// Proof holds the ordered sibling hashes from leaf to root.
// Because BranchHash sorts children lexicographically, no direction bits are needed.
type Proof struct {
	Siblings [][32]byte `json:"siblings"`
}

// ProofFor builds the minimal inclusion proof for leafIndex.
func (t *Tree) ProofFor(leafIndex int) (Proof, error) {
	if leafIndex < 0 || leafIndex >= len(t.leaves) {
		return Proof{}, fmt.Errorf("%w: %d", ErrLeafIndexOutOfRng, leafIndex)
	}
	var siblings [][32]byte
	idx := leafIndex
	for lvl := 0; lvl < len(t.levels)-1; lvl++ {
		nodes := t.levels[lvl]
		if idx%2 == 0 {
			if idx+1 < len(nodes) {
				siblings = append(siblings, nodes[idx+1])
			}
			// Else: odd trailing node was promoted directly with no sibling.
		} else {
			siblings = append(siblings, nodes[idx-1])
		}
		idx /= 2
	}
	return Proof{Siblings: siblings}, nil
}

// VerifyInclusion verifies that leaf is committed under root via proof.
func VerifyInclusion(root [32]byte, leaf Leaf, proof Proof) error {
	if len(proof.Siblings) > MaxTreeDepth {
		return fmt.Errorf("%w: proof has %d siblings (max %d)", ErrTreeTooDeep, len(proof.Siblings), MaxTreeDepth)
	}
	cur, err := leaf.Hash()
	if err != nil {
		return err
	}
	for _, sib := range proof.Siblings {
		cur = BranchHash(cur, sib)
	}
	if subtle.ConstantTimeCompare(cur[:], root[:]) != 1 {
		return ErrInvalidProof
	}
	return nil
}

// SigningContext returns the network-bound DIP-PQ-0004 §4 signing context.
func SigningContext(net address.Network) (string, error) {
	switch net {
	case address.Mainnet:
		return "dogecoin-pq:p2pqmr:v1:mainnet", nil
	case address.Testnet:
		return "dogecoin-pq:p2pqmr:v1:testnet", nil
	case address.Regtest:
		return "dogecoin-pq:p2pqmr:v1:regtest", nil
	default:
		return "", fmt.Errorf("%w: unknown network %q", ErrInvalidAddress, net)
	}
}

// SpendTranscript constructs the domain-separated message binding (root, leafHash, sighash).
func SpendTranscript(root, leafHash, sighash [32]byte) []byte {
	out := make([]byte, 0, len(SpendDomain)+1+32*3)
	out = append(out, []byte(SpendDomain)...)
	out = append(out, 0x00)
	out = append(out, root[:]...)
	out = append(out, leafHash[:]...)
	out = append(out, sighash[:]...)
	return out
}

// SpendProof bundles the selected leaf, Merkle inclusion proof, public key, and signature.
type SpendProof struct {
	Leaf      Leaf   `json:"leaf"`
	Proof     Proof  `json:"proof"`
	PubKey    []byte `json:"pubkey"`
	Signature []byte `json:"signature"`
}

// SignSpend creates an offline DIP-PQ-0004 spend proof for leafIndex in tree over sighash.
func SignSpend(tree *Tree, leafIndex int, kp *pqc.KeyPair, sighash [32]byte, net address.Network) (*SpendProof, error) {
	if tree == nil {
		return nil, ErrEmptyTree
	}
	if kp == nil {
		return nil, pqc.ErrInvalidKeySize
	}
	proof, err := tree.ProofFor(leafIndex)
	if err != nil {
		return nil, err
	}
	leaf := tree.leaves[leafIndex]
	if leaf.AlgID != kp.Algorithm {
		return nil, ErrPubKeyMismatch
	}
	pkHash, err := address.PubKeyHash(kp.Algorithm, kp.PublicKey)
	if err != nil {
		return nil, err
	}
	if subtle.ConstantTimeCompare(pkHash[:], leaf.PubKeyHash[:]) != 1 {
		return nil, ErrPubKeyMismatch
	}
	ctxStr, err := SigningContext(net)
	if err != nil {
		return nil, err
	}
	leafHash, err := leaf.Hash()
	if err != nil {
		return nil, err
	}
	transcript := SpendTranscript(tree.Root(), leafHash, sighash)
	sig, err := pqc.Sign(kp.Algorithm, kp.PrivateKey, transcript, []byte(ctxStr))
	if err != nil {
		return nil, err
	}
	return &SpendProof{
		Leaf:      leaf,
		Proof:     proof,
		PubKey:    bytes.Clone(kp.PublicKey),
		Signature: sig,
	}, nil
}

// VerifySpend executes all offline DIP-PQ-0004 §4 spend verification checks against root.
// observedRelBlocks is the caller-supplied UTXO confirmation age in blocks.
func VerifySpend(root [32]byte, sp *SpendProof, sighash [32]byte, net address.Network, observedRelBlocks uint32) error {
	if sp == nil {
		return ErrInvalidProof
	}
	if err := sp.Leaf.Validate(); err != nil {
		return err
	}
	if observedRelBlocks < sp.Leaf.RelativeLockBlocks {
		return fmt.Errorf("%w: observed=%d < required=%d", ErrRelativeLockActive, observedRelBlocks, sp.Leaf.RelativeLockBlocks)
	}
	spec, err := pqc.SpecOf(sp.Leaf.AlgID)
	if err != nil {
		return err
	}
	if len(sp.PubKey) != spec.PubKeyBytes {
		return fmt.Errorf("%w: pubkey len %d, want %d", ErrPubKeyMismatch, len(sp.PubKey), spec.PubKeyBytes)
	}
	if len(sp.Signature) != spec.SigBytes {
		return ErrSignatureInvalid
	}
	gotHash, err := address.PubKeyHash(sp.Leaf.AlgID, sp.PubKey)
	if err != nil {
		return err
	}
	if subtle.ConstantTimeCompare(gotHash[:], sp.Leaf.PubKeyHash[:]) != 1 {
		return ErrPubKeyMismatch
	}
	if err := VerifyInclusion(root, sp.Leaf, sp.Proof); err != nil {
		return err
	}
	ctxStr, err := SigningContext(net)
	if err != nil {
		return err
	}
	leafHash, err := sp.Leaf.Hash()
	if err != nil {
		return err
	}
	transcript := SpendTranscript(root, leafHash, sighash)
	ok, err := pqc.Verify(sp.Leaf.AlgID, sp.PubKey, transcript, sp.Signature, []byte(ctxStr))
	if err != nil || !ok {
		return ErrSignatureInvalid
	}
	return nil
}

// ScriptPubKey builds the 35-byte candidate DIP-PQ-0004 §3.2 scriptPubKey:
// OP_1 (0x51) || OP_PUSHBYTES_33 (0x21) || 0x01 || merkle_root(32B).
func ScriptPubKey(root [32]byte) []byte {
	out := make([]byte, 35)
	out[0] = 0x51
	out[1] = 0x21
	out[2] = AddressVersion1
	copy(out[3:], root[:])
	return out
}

// ParseScriptPubKey extracts the 32-byte Merkle root from a 35-byte candidate P2PQMR scriptPubKey.
func ParseScriptPubKey(script []byte) ([32]byte, error) {
	var root [32]byte
	if len(script) != 35 || script[0] != 0x51 || script[1] != 0x21 || script[2] != AddressVersion1 {
		return root, ErrInvalidScript
	}
	copy(root[:], script[3:35])
	return root, nil
}

// DecodedAddress holds a parsed Bech32m P2PQMR (version = 0x01) address.
type DecodedAddress struct {
	Network    address.Network
	Version    byte
	MerkleRoot [32]byte
}

// EncodeAddress encodes a 32-byte Merkle root into a Bech32m P2PQMR address
// (33-byte payload: [0x01 || merkle_root(32B)]).
func EncodeAddress(net address.Network, root [32]byte) (string, error) {
	if net != address.Mainnet && net != address.Testnet && net != address.Regtest {
		return "", fmt.Errorf("%w: unknown network %q", ErrInvalidAddress, net)
	}
	raw := make([]byte, 33)
	raw[0] = AddressVersion1
	copy(raw[1:], root[:])
	data5, err := convertBits(raw, 8, 5, true)
	if err != nil {
		return "", err
	}
	return bech32mEncode(string(net), data5)
}

// DecodeAddress parses and validates a Bech32m P2PQMR (version = 0x01) address,
// strictly rejecting version 0x00 (P2PQH) or non-33-byte payloads.
func DecodeAddress(addr string) (*DecodedAddress, error) {
	hrp, data5, err := bech32mDecode(addr)
	if err != nil {
		return nil, err
	}
	net := address.Network(hrp)
	if net != address.Mainnet && net != address.Testnet && net != address.Regtest {
		return nil, fmt.Errorf("%w: unsupported hrp %q", ErrInvalidAddress, hrp)
	}
	raw, err := convertBits(data5, 5, 8, false)
	if err != nil {
		return nil, ErrInvalidAddress
	}
	if len(raw) != 33 {
		return nil, fmt.Errorf("%w: payload len %d, want 33", ErrInvalidAddress, len(raw))
	}
	if raw[0] != AddressVersion1 {
		return nil, fmt.Errorf("%w: version 0x%02x, want 0x01", ErrInvalidAddress, raw[0])
	}
	out := &DecodedAddress{
		Network: net,
		Version: raw[0],
	}
	copy(out.MerkleRoot[:], raw[1:])
	return out, nil
}

// --- Self-contained BIP-350 Bech32m helpers ---

var bech32Gen = [5]uint32{0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3}

func polymod(values []byte) uint32 {
	chk := uint32(1)
	for _, v := range values {
		top := chk >> 25
		chk = (chk&0x1ffffff)<<5 ^ uint32(v)
		for i := 0; i < 5; i++ {
			if (top>>uint(i))&1 == 1 {
				chk ^= bech32Gen[i]
			}
		}
	}
	return chk
}

func hrpExpand(hrp string) []byte {
	out := make([]byte, 0, len(hrp)*2+1)
	for i := 0; i < len(hrp); i++ {
		out = append(out, hrp[i]>>5)
	}
	out = append(out, 0)
	for i := 0; i < len(hrp); i++ {
		out = append(out, hrp[i]&31)
	}
	return out
}

func createChecksum(hrp string, data []byte) []byte {
	vals := append(hrpExpand(hrp), data...)
	vals = append(vals, 0, 0, 0, 0, 0, 0)
	mod := polymod(vals) ^ bech32mConst
	out := make([]byte, 6)
	for i := 0; i < 6; i++ {
		out[i] = byte((mod >> uint(5*(5-i))) & 31)
	}
	return out
}

func bech32mEncode(hrp string, data []byte) (string, error) {
	if len(hrp) == 0 {
		return "", ErrInvalidAddress
	}
	combined := append(append([]byte(nil), data...), createChecksum(hrp, data)...)
	var b strings.Builder
	b.Grow(len(hrp) + 1 + len(combined))
	b.WriteString(hrp)
	b.WriteByte('1')
	for _, d := range combined {
		if int(d) >= len(bech32mCharset) {
			return "", ErrInvalidAddress
		}
		b.WriteByte(bech32mCharset[d])
	}
	return b.String(), nil
}

func bech32mDecode(s string) (string, []byte, error) {
	if len(s) < 8 || len(s) > maxBech32mLength {
		return "", nil, ErrInvalidAddress
	}
	var hasLower, hasUpper bool
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c < 33 || c > 126 {
			return "", nil, ErrInvalidAddress
		}
		if c >= 'a' && c <= 'z' {
			hasLower = true
		}
		if c >= 'A' && c <= 'Z' {
			hasUpper = true
		}
	}
	if hasLower && hasUpper {
		return "", nil, ErrInvalidAddress
	}
	lower := strings.ToLower(s)
	pos := strings.LastIndexByte(lower, '1')
	if pos < 1 || pos+7 > len(lower) {
		return "", nil, ErrInvalidAddress
	}
	hrp := lower[:pos]
	dataPart := lower[pos+1:]
	data := make([]byte, len(dataPart))
	for i := 0; i < len(dataPart); i++ {
		idx := strings.IndexByte(bech32mCharset, dataPart[i])
		if idx < 0 {
			return "", nil, ErrInvalidAddress
		}
		data[i] = byte(idx)
	}
	if polymod(append(hrpExpand(hrp), data...)) != bech32mConst {
		return "", nil, ErrInvalidChecksum
	}
	return hrp, data[:len(data)-6], nil
}

func convertBits(data []byte, fromBits, toBits uint, pad bool) ([]byte, error) {
	acc := uint32(0)
	bits := uint(0)
	maxv := uint32((1 << toBits) - 1)
	var out []byte
	for _, value := range data {
		if uint32(value)>>fromBits != 0 {
			return nil, ErrInvalidAddress
		}
		acc = (acc << fromBits) | uint32(value)
		bits += fromBits
		for bits >= toBits {
			bits -= toBits
			out = append(out, byte((acc>>bits)&maxv))
		}
	}
	if pad {
		if bits > 0 {
			out = append(out, byte((acc<<(toBits-bits))&maxv))
		}
	} else if bits >= fromBits || ((acc<<(toBits-bits))&maxv) != 0 {
		return nil, ErrInvalidAddress
	}
	return out, nil
}
