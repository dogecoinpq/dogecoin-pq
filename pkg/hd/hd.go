// Package hd implements DIP-PQ-0005 deterministic, hardened-only HKDF-SHA256
// post-quantum key derivation from a single 256..1024-bit master seed for all
// local pkg/pqc algorithms (0x01 ML-DSA-44, 0x02 ML-DSA-65, 0x03 SLH-DSA-128s,
// and 0x11 Hybrid secp256k1 + ML-DSA-44).
package hd

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"

	"github.com/cloudflare/circl/sign/mldsa/mldsa44"
	"github.com/cloudflare/circl/sign/mldsa/mldsa65"
	"github.com/cloudflare/circl/sign/slhdsa"
	"github.com/decred/dcrd/dcrec/secp256k1/v4"

	"github.com/dogecoinpq/dogecoin-pq/pkg/address"
	"github.com/dogecoinpq/dogecoin-pq/pkg/pqc"
)

const (
	MasterSalt        = "dogecoin-pq:hd-master:v1"
	DeriveDomain      = "dogecoin-pq:hd-derive:v1"
	FingerprintDomain = "dogecoin-pq:hd-fingerprint:v1"

	MinSeedBytes = 32  // 256-bit minimum entropy (128-bit post-quantum Grover margin)
	MaxSeedBytes = 128 // Accommodates 64-byte BIP-39 seeds while bounding input size

	// Standard change roles for DIP-PQ-0005 paths.
	ChangeExternal  uint32 = 0 // External receiving addresses
	ChangeInternal  uint32 = 1 // Internal change addresses
	ChangeEmergency uint32 = 2 // Emergency recovery branch (e.g. P2PQMR hash-only fallback)
)

var (
	ErrInvalidSeedLength   = errors.New("hd: master seed must be between 32 and 128 bytes")
	ErrMasterUninitialized = errors.New("hd: master is nil or uninitialized")
	ErrMasterRetired       = errors.New("hd: master has been zeroized and retired")
	ErrInvalidPath         = errors.New("hd: invalid derivation path")
	ErrScalarDerivation    = errors.New("hd: failed to derive valid secp256k1 scalar")
)

// Path identifies a deterministic hardened key slot under DIP-PQ-0005.
type Path struct {
	Network   address.Network `json:"network"`
	Algorithm pqc.AlgorithmID `json:"alg_id"`
	Account   uint32          `json:"account"`
	Change    uint32          `json:"change"`
	Index     uint32          `json:"index"`
}

// Validate checks network HRP, supported algorithm ID, and allowed change role.
func (p Path) Validate() error {
	if p.Network != address.Mainnet && p.Network != address.Testnet && p.Network != address.Regtest {
		return fmt.Errorf("%w: unsupported network %q", ErrInvalidPath, p.Network)
	}
	if _, err := pqc.SpecOf(p.Algorithm); err != nil {
		return fmt.Errorf("%w: %v", ErrInvalidPath, err)
	}
	if p.Change > ChangeEmergency {
		return fmt.Errorf("%w: change role %d exceeds max %d", ErrInvalidPath, p.Change, ChangeEmergency)
	}
	return nil
}

// Master holds the HKDF-Extract-SHA256 master pseudorandom key (PRK) and tracks
// explicit initialization and retirement state.
// Call Zeroize when finished deriving keys; once retired, all derivation methods
// return ErrMasterRetired and no key material.
type Master struct {
	prk         [32]byte
	initialized bool
	retired     bool
}

// NewMaster derives a Master PRK from a 32..128-byte seed via RFC 5869 HKDF-Extract-SHA256.
func NewMaster(seed []byte) (*Master, error) {
	if len(seed) < MinSeedBytes || len(seed) > MaxSeedBytes {
		return nil, fmt.Errorf("%w: got %d bytes", ErrInvalidSeedLength, len(seed))
	}
	prk := hkdfExtractSHA256([]byte(MasterSalt), seed)
	return &Master{prk: prk, initialized: true}, nil
}

func (m *Master) checkActive() error {
	if m == nil || !m.initialized {
		return ErrMasterUninitialized
	}
	if m.retired {
		return ErrMasterRetired
	}
	return nil
}

// IsActive reports whether m is initialized and has not been retired via Zeroize.
func (m *Master) IsActive() bool {
	return m != nil && m.initialized && !m.retired
}

// Fingerprint returns a 4-byte public identifier for this master seed derived via
// an isolated domain (FingerprintDomain) independent of all signing key paths.
func (m *Master) Fingerprint() ([4]byte, error) {
	var fp [4]byte
	if err := m.checkActive(); err != nil {
		return fp, err
	}
	var expanded [32]byte
	defer Zeroize(expanded[:])
	if err := hkdfExpandSHA256(m.prk[:], []byte(FingerprintDomain), expanded[:]); err != nil {
		return fp, err
	}
	sum := sha256.Sum256(expanded[:])
	copy(fp[:], sum[:4])
	return fp, nil
}

// Zeroize overwrites the master PRK in memory and permanently retires m.
// Calling Zeroize repeatedly or on a nil/uninitialized Master is safe and idempotent.
func (m *Master) Zeroize() {
	if m == nil {
		return
	}
	Zeroize(m.prk[:])
	if m.initialized {
		m.retired = true
	}
}

// Zeroize overwrites a byte slice with zeros.
func Zeroize(b []byte) {
	for i := range b {
		b[i] = 0
	}
}

// DeriveKeyPair deterministically derives a pkg/pqc KeyPair for path with zero
// external randomness, enabling exact backup-and-restore across devices.
// Returns ErrMasterUninitialized or ErrMasterRetired (and nil KeyPair) if m is inactive.
func (m *Master) DeriveKeyPair(path Path) (*pqc.KeyPair, error) {
	if err := m.checkActive(); err != nil {
		return nil, err
	}
	if err := path.Validate(); err != nil {
		return nil, err
	}

	switch path.Algorithm {
	case pqc.AlgMLDSA44:
		var seed32 [mldsa44.SeedSize]byte
		defer Zeroize(seed32[:])
		if err := hkdfExpandSHA256(m.prk[:], deriveInfo(path, "mldsa44"), seed32[:]); err != nil {
			return nil, err
		}
		pk, sk := mldsa44.NewKeyFromSeed(&seed32)
		pub, err := pk.MarshalBinary()
		if err != nil {
			return nil, err
		}
		priv, err := sk.MarshalBinary()
		if err != nil {
			return nil, err
		}
		return &pqc.KeyPair{Algorithm: path.Algorithm, PublicKey: pub, PrivateKey: priv}, nil

	case pqc.AlgMLDSA65:
		var seed32 [mldsa65.SeedSize]byte
		defer Zeroize(seed32[:])
		if err := hkdfExpandSHA256(m.prk[:], deriveInfo(path, "mldsa65"), seed32[:]); err != nil {
			return nil, err
		}
		pk, sk := mldsa65.NewKeyFromSeed(&seed32)
		pub, err := pk.MarshalBinary()
		if err != nil {
			return nil, err
		}
		priv, err := sk.MarshalBinary()
		if err != nil {
			return nil, err
		}
		return &pqc.KeyPair{Algorithm: path.Algorithm, PublicKey: pub, PrivateKey: priv}, nil

	case pqc.AlgSLHDSASHA2128s:
		var seed48 [48]byte
		defer Zeroize(seed48[:])
		if err := hkdfExpandSHA256(m.prk[:], deriveInfo(path, "slhdsa128s"), seed48[:]); err != nil {
			return nil, err
		}
		pk, sk, err := slhdsa.GenerateKey(bytes.NewReader(seed48[:]), slhdsa.SHA2_128s)
		if err != nil {
			return nil, err
		}
		pub, err := pk.MarshalBinary()
		if err != nil {
			return nil, err
		}
		priv, err := sk.MarshalBinary()
		if err != nil {
			return nil, err
		}
		return &pqc.KeyPair{Algorithm: path.Algorithm, PublicKey: pub, PrivateKey: priv}, nil

	case pqc.AlgHybridSecp256k1MLDSA44:
		ecPriv, ecPub, err := deriveSecp256k1(m.prk[:], path)
		if err != nil {
			return nil, err
		}
		defer Zeroize(ecPriv[:])

		var pqSeed [mldsa44.SeedSize]byte
		defer Zeroize(pqSeed[:])
		if err := hkdfExpandSHA256(m.prk[:], deriveInfo(path, "mldsa44"), pqSeed[:]); err != nil {
			return nil, err
		}
		pqPK, pqSK := mldsa44.NewKeyFromSeed(&pqSeed)
		pqPub, err := pqPK.MarshalBinary()
		if err != nil {
			return nil, err
		}
		pqPriv, err := pqSK.MarshalBinary()
		if err != nil {
			return nil, err
		}

		pub := make([]byte, 0, len(ecPub)+len(pqPub))
		pub = append(pub, ecPub...)
		pub = append(pub, pqPub...)

		priv := make([]byte, 0, len(ecPriv)+len(pqPriv))
		priv = append(priv, ecPriv[:]...)
		priv = append(priv, pqPriv...)
		return &pqc.KeyPair{Algorithm: path.Algorithm, PublicKey: pub, PrivateKey: priv}, nil

	default:
		return nil, fmt.Errorf("%w: 0x%02x", pqc.ErrUnsupportedAlgorithm, byte(path.Algorithm))
	}
}

// DeriveP2PQHAddress deterministically derives both the KeyPair and its Bech32m
// P2PQH address for path.
func (m *Master) DeriveP2PQHAddress(path Path) (string, *pqc.KeyPair, error) {
	kp, err := m.DeriveKeyPair(path)
	if err != nil {
		return "", nil, err
	}
	addr, err := address.EncodeP2PQH(path.Network, kp.Algorithm, kp.PublicKey)
	if err != nil {
		Zeroize(kp.PrivateKey)
		return "", nil, err
	}
	return addr, kp, nil
}

func deriveSecp256k1(prk []byte, path Path) ([32]byte, []byte, error) {
	baseInfo := deriveInfo(path, "secp256k1")
	info := make([]byte, len(baseInfo)+1)
	copy(info, baseInfo)
	var candidate [32]byte
	for ctr := 0; ctr <= 255; ctr++ {
		info[len(baseInfo)] = byte(ctr)
		if err := hkdfExpandSHA256(prk, info, candidate[:]); err != nil {
			Zeroize(candidate[:])
			return [32]byte{}, nil, err
		}
		var scalar secp256k1.ModNScalar
		if overflow := scalar.SetByteSlice(candidate[:]); !overflow && !scalar.IsZero() {
			sk := secp256k1.NewPrivateKey(&scalar)
			pub := sk.PubKey().SerializeCompressed()
			sk.Zero()
			return candidate, pub, nil
		}
	}
	Zeroize(candidate[:])
	return [32]byte{}, nil, ErrScalarDerivation
}

func deriveInfo(p Path, role string) []byte {
	netStr := string(p.Network)
	out := make([]byte, 0, len(DeriveDomain)+1+1+len(netStr)+1+12+1+len(role))
	out = append(out, []byte(DeriveDomain)...)
	out = append(out, 0x00)
	out = append(out, byte(len(netStr)))
	out = append(out, []byte(netStr)...)
	out = append(out, byte(p.Algorithm))
	var buf [4]byte
	binary.BigEndian.PutUint32(buf[:], p.Account)
	out = append(out, buf[:]...)
	binary.BigEndian.PutUint32(buf[:], p.Change)
	out = append(out, buf[:]...)
	binary.BigEndian.PutUint32(buf[:], p.Index)
	out = append(out, buf[:]...)
	out = append(out, byte(len(role)))
	out = append(out, []byte(role)...)
	return out
}

// --- Self-contained RFC 5869 HKDF-SHA256 ---

func hkdfExtractSHA256(salt, ikm []byte) [32]byte {
	mac := hmac.New(sha256.New, salt)
	mac.Write(ikm)
	var out [32]byte
	copy(out[:], mac.Sum(nil))
	return out
}

func hkdfExpandSHA256(prk, info, dst []byte) error {
	if len(dst) == 0 || len(dst) > 255*sha256.Size {
		return errors.New("hd: invalid HKDF-Expand output length")
	}
	var t []byte
	pos := 0
	var counter byte = 1
	for pos < len(dst) {
		mac := hmac.New(sha256.New, prk)
		mac.Write(t)
		mac.Write(info)
		mac.Write([]byte{counter})
		t = mac.Sum(t[:0])
		n := copy(dst[pos:], t)
		pos += n
		counter++
	}
	Zeroize(t)
	return nil
}
