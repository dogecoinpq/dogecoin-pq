// Package migration implements the two-phase Commit-Reveal migration protocol
// (DIP-PQ-0002) designed to protect legacy Dogecoin P2PKH UTXOs against
// in-flight quantum mempool front-running during ~60-second block intervals.
package migration

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"math/big"

	"github.com/dogecoinpq/dogecoin-pq/pkg/address"
	"github.com/dogecoinpq/dogecoin-pq/pkg/pqc"
)

const (
	CommitDomain           = "dogecoin-pq:migrate-commit:v1"
	RevealSignContext      = "dogecoin-pq:migrate-reveal:v1"
	MinCommitConfirmations = 6 // ~6 minutes on Dogecoin mainnet before reveal spend
	SaltSize               = 32
)

var (
	ErrInvalidLegacyAddr   = errors.New("migration: invalid legacy Dogecoin Base58Check address")
	ErrNetworkMismatch     = errors.New("migration: legacy address network does not match destination P2PQH network")
	ErrInvalidUTXO         = errors.New("migration: invalid legacy UTXO reference")
	ErrInvalidSalt         = errors.New("migration: salt must be 32 bytes")
	ErrCommitMismatch      = errors.New("migration: reveal does not match on-chain commitment")
	ErrCommitNotMature     = errors.New("migration: commitment has not reached minimum confirmation depth")
	ErrDestinationMismatch = errors.New("migration: PQ public key does not match destination P2PQH address")
	ErrInvalidPQSignature  = errors.New("migration: invalid destination PQC ownership signature")
)

// UTXORef identifies a legacy Dogecoin UTXO to migrate.
type UTXORef struct {
	TxID string `json:"txid"` // 64-char hex
	Vout uint32 `json:"vout"`
}

// Intent is the private migration preimage committed in Phase 1 (before revealing
// the legacy secp256k1 public key) and revealed in Phase 2 once confirmed.
type Intent struct {
	LegacyAddress string  `json:"legacy_address"`  // e.g. D... P2PKH address
	DestPQAddress string  `json:"dest_pq_address"` // e.g. dq1... P2PQH address
	UTXO          UTXORef `json:"utxo"`
	SaltHex       string  `json:"salt_hex"` // 32-byte random blinding salt
}

// Commitment is the compact 32-byte hash published in Phase 1 (e.g. OP_RETURN).
// It hides the legacy public key and destination linkability until Phase 2.
type Commitment struct {
	HashHex     string `json:"commit_hash_hex"`
	OpReturnHex string `json:"op_return_payload_hex"` // "DPQ1" || commitHash(32B) = 36 bytes
}

// RevealProof is the Phase 2 proof proving both commitment preimage validity
// and active ownership of the destination P2PQH address.
type RevealProof struct {
	Intent       Intent          `json:"intent"`
	Algorithm    pqc.AlgorithmID `json:"algorithm"`
	DestPubKey   []byte          `json:"dest_pubkey"`
	DestPQSig    []byte          `json:"dest_pq_sig"`
	CommitHeight int64           `json:"commit_height"`
	RevealHeight int64           `json:"reveal_height"`
}

// NewSalt generates a cryptographically secure 32-byte random salt.
func NewSalt() ([]byte, error) {
	b := make([]byte, SaltSize)
	if _, err := rand.Read(b); err != nil {
		return nil, err
	}
	return b, nil
}

// BuildCommitment computes the deterministic Phase 1 commitment hash and 36-byte OP_RETURN payload.
func BuildCommitment(intent Intent) (*Commitment, error) {
	hash, err := computeCommitHash(intent)
	if err != nil {
		return nil, err
	}
	payload := make([]byte, 4+32)
	copy(payload[0:4], []byte("DPQ1"))
	copy(payload[4:], hash[:])
	return &Commitment{
		HashHex:     hex.EncodeToString(hash[:]),
		OpReturnHex: hex.EncodeToString(payload),
	}, nil
}

// BuildReveal creates a signed Phase 2 migration reveal proof binding the commitment
// to the destination PQC keypair.
func BuildReveal(intent Intent, kp *pqc.KeyPair, commitHeight, revealHeight int64) (*RevealProof, error) {
	if kp == nil {
		return nil, pqc.ErrInvalidKeySize
	}
	if commitHeight <= 0 {
		return nil, fmt.Errorf("%w: commit height must be positive", ErrCommitNotMature)
	}
	dec, err := address.DecodeP2PQH(intent.DestPQAddress)
	if err != nil {
		return nil, err
	}
	if dec.Algorithm != kp.Algorithm || !dec.MatchesPublicKey(kp.PublicKey) {
		return nil, ErrDestinationMismatch
	}
	commitHash, err := computeCommitHash(intent)
	if err != nil {
		return nil, err
	}
	transcript := revealTranscript(commitHash, commitHeight)
	sig, err := pqc.Sign(kp.Algorithm, kp.PrivateKey, transcript, []byte(RevealSignContext))
	if err != nil {
		return nil, err
	}
	return &RevealProof{
		Intent:       intent,
		Algorithm:    kp.Algorithm,
		DestPubKey:   kp.PublicKey,
		DestPQSig:    sig,
		CommitHeight: commitHeight,
		RevealHeight: revealHeight,
	}, nil
}

// VerifyReveal checks an offline proof against a caller-supplied commitment.
// Heights are inputs, not evidence of block inclusion or legacy spend authority.
func VerifyReveal(commitHashHex string, proof *RevealProof) error {
	if proof == nil {
		return ErrCommitMismatch
	}
	if proof.CommitHeight <= 0 || proof.RevealHeight < proof.CommitHeight ||
		proof.RevealHeight-proof.CommitHeight < MinCommitConfirmations {
		return fmt.Errorf("%w: commit=%d reveal=%d minimum depth=%d",
			ErrCommitNotMature, proof.CommitHeight, proof.RevealHeight, MinCommitConfirmations)
	}
	expectedHash, err := hex.DecodeString(commitHashHex)
	if err != nil || len(expectedHash) != 32 {
		return ErrCommitMismatch
	}
	gotHash, err := computeCommitHash(proof.Intent)
	if err != nil {
		return err
	}
	if subtle.ConstantTimeCompare(gotHash[:], expectedHash) != 1 {
		return ErrCommitMismatch
	}
	dec, err := address.DecodeP2PQH(proof.Intent.DestPQAddress)
	if err != nil {
		return err
	}
	if dec.Algorithm != proof.Algorithm || !dec.MatchesPublicKey(proof.DestPubKey) {
		return ErrDestinationMismatch
	}
	transcript := revealTranscript(gotHash, proof.CommitHeight)
	ok, err := pqc.Verify(proof.Algorithm, proof.DestPubKey, transcript, proof.DestPQSig, []byte(RevealSignContext))
	if err != nil || !ok {
		return ErrInvalidPQSignature
	}
	return nil
}

func computeCommitHash(intent Intent) ([32]byte, error) {
	dec, err := address.DecodeP2PQH(intent.DestPQAddress)
	if err != nil {
		return [32]byte{}, err
	}
	if err := validateLegacyDogecoinAddress(intent.LegacyAddress, dec.Network); err != nil {
		return [32]byte{}, err
	}
	txidBytes, err := hex.DecodeString(intent.UTXO.TxID)
	if err != nil || len(txidBytes) != 32 {
		return [32]byte{}, ErrInvalidUTXO
	}
	salt, err := hex.DecodeString(intent.SaltHex)
	if err != nil || len(salt) != SaltSize {
		return [32]byte{}, ErrInvalidSalt
	}
	h := sha256.New()
	h.Write([]byte(CommitDomain))
	h.Write([]byte{0x00})
	writeLenPrefixed(h, []byte(intent.LegacyAddress))
	writeLenPrefixed(h, []byte(intent.DestPQAddress))
	h.Write(txidBytes)
	var voutBuf [4]byte
	binary.LittleEndian.PutUint32(voutBuf[:], intent.UTXO.Vout)
	h.Write(voutBuf[:])
	h.Write(salt)
	var out [32]byte
	copy(out[:], h.Sum(nil))
	return out, nil
}

func revealTranscript(commitHash [32]byte, commitHeight int64) []byte {
	out := make([]byte, 32+8)
	copy(out[:32], commitHash[:])
	binary.LittleEndian.PutUint64(out[32:], uint64(commitHeight))
	return out
}

func writeLenPrefixed(h interface{ Write([]byte) (int, error) }, b []byte) {
	var lb [4]byte
	binary.LittleEndian.PutUint32(lb[:], uint32(len(b)))
	_, _ = h.Write(lb[:])
	_, _ = h.Write(b)
}

// --- Self-contained Dogecoin Base58Check validator ---

const b58Alphabet = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"

func validateLegacyDogecoinAddress(addr string, targetNet address.Network) error {
	if len(addr) < 26 || len(addr) > 36 {
		return ErrInvalidLegacyAddr
	}
	raw, err := base58Decode(addr)
	if err != nil || len(raw) != 25 {
		return ErrInvalidLegacyAddr
	}
	first := sha256.Sum256(raw[:21])
	second := sha256.Sum256(first[:])
	if subtle.ConstantTimeCompare(second[:4], raw[21:25]) != 1 {
		return ErrInvalidLegacyAddr
	}
	ver := raw[0]
	switch targetNet {
	case address.Mainnet:
		// Dogecoin Mainnet: 0x1e (30, D... P2PKH), 0x16 (22, 9.../A... P2SH)
		if ver != 0x1e && ver != 0x16 {
			return fmt.Errorf("%w: legacy version 0x%02x incompatible with mainnet (%s)", ErrNetworkMismatch, ver, targetNet)
		}
	case address.Testnet:
		// Dogecoin Testnet: 0x71 (113, n... P2PKH), 0xc4 (196, 2... P2SH)
		if ver != 0x71 && ver != 0xc4 {
			return fmt.Errorf("%w: legacy version 0x%02x incompatible with testnet (%s)", ErrNetworkMismatch, ver, targetNet)
		}
	case address.Regtest:
		// Dogecoin Regtest: 0x6f (111, m.../n... P2PKH), 0x71 (testnet compat), 0xc4 (196, 2... P2SH)
		if ver != 0x6f && ver != 0x71 && ver != 0xc4 {
			return fmt.Errorf("%w: legacy version 0x%02x incompatible with regtest (%s)", ErrNetworkMismatch, ver, targetNet)
		}
	default:
		return ErrNetworkMismatch
	}
	return nil
}

func base58Decode(s string) ([]byte, error) {
	num := big.NewInt(0)
	base := big.NewInt(58)
	for i := 0; i < len(s); i++ {
		c := s[i]
		idx := -1
		for j := 0; j < len(b58Alphabet); j++ {
			if b58Alphabet[j] == c {
				idx = j
				break
			}
		}
		if idx < 0 {
			return nil, ErrInvalidLegacyAddr
		}
		num.Mul(num, base)
		num.Add(num, big.NewInt(int64(idx)))
	}
	decoded := num.Bytes()
	leadingZeros := 0
	for leadingZeros < len(s) && s[leadingZeros] == '1' {
		leadingZeros++
	}
	out := make([]byte, leadingZeros+len(decoded))
	copy(out[leadingZeros:], decoded)
	return out, nil
}
