// Package pqc provides unified, domain-separated NIST Post-Quantum Cryptography
// (FIPS 204 ML-DSA and FIPS 205 SLH-DSA) primitives for Dogecoin post-quantum research.
package pqc

import (
	"crypto/rand"
	"errors"
	"fmt"
	"strings"

	"github.com/cloudflare/circl/sign/mldsa/mldsa44"
	"github.com/cloudflare/circl/sign/mldsa/mldsa65"
	"github.com/cloudflare/circl/sign/slhdsa"
)

// AlgorithmID identifies a post-quantum signature algorithm in P2PQH addresses
// and protocol envelopes. Values are frozen once assigned.
type AlgorithmID byte

const (
	// AlgMLDSA44 is NIST FIPS 204 ML-DSA-44 (Category 2, Module-LWE lattice).
	// Primary candidate for everyday post-quantum Dogecoin transactions.
	AlgMLDSA44 AlgorithmID = 0x01

	// AlgMLDSA65 is NIST FIPS 204 ML-DSA-65 (Category 3, Module-LWE lattice).
	// Higher security margin candidate for institutional/treasury vaults.
	AlgMLDSA65 AlgorithmID = 0x02

	// AlgSLHDSASHA2128s is NIST FIPS 205 SLH-DSA-SHA2-128s (Category 1, stateless hash-based).
	// Conservative cold-storage fallback relying strictly on SHA-256 hash security.
	AlgSLHDSASHA2128s AlgorithmID = 0x03

	// AlgFNDSA512 is reserved for NIST FIPS 206 FN-DSA-512 (Falcon-512) once standardized.
	AlgFNDSA512 AlgorithmID = 0x04
)

// DefaultContext is the domain-separation context string passed to FIPS 204 / FIPS 205
// signing and verification to prevent cross-protocol signature replay.
const DefaultContext = "dogecoin-pq:v1"

var (
	ErrUnsupportedAlgorithm = errors.New("pqc: unsupported algorithm")
	ErrInvalidKeySize       = errors.New("pqc: invalid key size")
	ErrInvalidSignature     = errors.New("pqc: invalid signature")
	ErrContextTooLong       = errors.New("pqc: context exceeds 255 bytes")
)

// Spec describes static cryptographic parameters of an algorithm.
type Spec struct {
	ID            AlgorithmID `json:"id"`
	Name          string      `json:"name"`
	Standard      string      `json:"standard"`
	SecurityBasis string      `json:"security_basis"`
	NISTLevel     int         `json:"nist_level"`
	PubKeyBytes   int         `json:"pubkey_bytes"`
	PrivKeyBytes  int         `json:"privkey_bytes"`
	SigBytes      int         `json:"sig_bytes"`
}

// KeyPair holds raw serialized public and private keys for a given AlgorithmID.
type KeyPair struct {
	Algorithm  AlgorithmID
	PublicKey  []byte
	PrivateKey []byte
}

// Supported returns all implemented algorithms in recommended order.
func Supported() []AlgorithmID {
	return []AlgorithmID{AlgMLDSA44, AlgMLDSA65, AlgSLHDSASHA2128s}
}

// ParseAlgorithm parses a human-readable algorithm name (case-insensitive).
func ParseAlgorithm(name string) (AlgorithmID, error) {
	switch strings.ToLower(strings.TrimSpace(name)) {
	case "mldsa44", "ml-dsa-44", "dilithium2":
		return AlgMLDSA44, nil
	case "mldsa65", "ml-dsa-65", "dilithium3":
		return AlgMLDSA65, nil
	case "slhdsa128s", "slh-dsa-128s", "slh-dsa-sha2-128s", "sphincs+":
		return AlgSLHDSASHA2128s, nil
	default:
		return 0, fmt.Errorf("%w: %q (supported: mldsa44, mldsa65, slhdsa128s)", ErrUnsupportedAlgorithm, name)
	}
}

// SpecOf returns the static specification of an implemented algorithm.
func SpecOf(alg AlgorithmID) (Spec, error) {
	switch alg {
	case AlgMLDSA44:
		return Spec{
			ID:            AlgMLDSA44,
			Name:          "ML-DSA-44",
			Standard:      "NIST FIPS 204",
			SecurityBasis: "Module-LWE Lattice",
			NISTLevel:     2,
			PubKeyBytes:   mldsa44.PublicKeySize,
			PrivKeyBytes:  mldsa44.PrivateKeySize,
			SigBytes:      mldsa44.SignatureSize,
		}, nil
	case AlgMLDSA65:
		return Spec{
			ID:            AlgMLDSA65,
			Name:          "ML-DSA-65",
			Standard:      "NIST FIPS 204",
			SecurityBasis: "Module-LWE Lattice",
			NISTLevel:     3,
			PubKeyBytes:   mldsa65.PublicKeySize,
			PrivKeyBytes:  mldsa65.PrivateKeySize,
			SigBytes:      mldsa65.SignatureSize,
		}, nil
	case AlgSLHDSASHA2128s:
		return Spec{
			ID:            AlgSLHDSASHA2128s,
			Name:          "SLH-DSA-SHA2-128s",
			Standard:      "NIST FIPS 205",
			SecurityBasis: "Stateless Hash-Based (SHA-256)",
			NISTLevel:     1,
			PubKeyBytes:   32,
			PrivKeyBytes:  64,
			SigBytes:      7856,
		}, nil
	default:
		return Spec{}, fmt.Errorf("%w: 0x%02x", ErrUnsupportedAlgorithm, byte(alg))
	}
}

// GenerateKey generates a fresh cryptographically secure keypair for alg.
func GenerateKey(alg AlgorithmID) (*KeyPair, error) {
	switch alg {
	case AlgMLDSA44:
		pk, sk, err := mldsa44.GenerateKey(rand.Reader)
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
		return &KeyPair{Algorithm: alg, PublicKey: pub, PrivateKey: priv}, nil

	case AlgMLDSA65:
		pk, sk, err := mldsa65.GenerateKey(rand.Reader)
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
		return &KeyPair{Algorithm: alg, PublicKey: pub, PrivateKey: priv}, nil

	case AlgSLHDSASHA2128s:
		pk, sk, err := slhdsa.GenerateKey(rand.Reader, slhdsa.SHA2_128s)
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
		return &KeyPair{Algorithm: alg, PublicKey: pub, PrivateKey: priv}, nil

	default:
		return nil, fmt.Errorf("%w: 0x%02x", ErrUnsupportedAlgorithm, byte(alg))
	}
}

func resolveContext(ctx []byte) ([]byte, error) {
	if len(ctx) == 0 {
		ctx = []byte(DefaultContext)
	}
	if len(ctx) > 255 {
		return nil, ErrContextTooLong
	}
	return ctx, nil
}

// Sign produces a domain-separated post-quantum signature over msg using privKey.
// If ctx is empty, DefaultContext is used.
func Sign(alg AlgorithmID, privKey, msg, ctx []byte) ([]byte, error) {
	c, err := resolveContext(ctx)
	if err != nil {
		return nil, err
	}
	switch alg {
	case AlgMLDSA44:
		var sk mldsa44.PrivateKey
		if err := sk.UnmarshalBinary(privKey); err != nil {
			return nil, fmt.Errorf("%w: %v", ErrInvalidKeySize, err)
		}
		sig := make([]byte, mldsa44.SignatureSize)
		if err := mldsa44.SignTo(&sk, msg, c, false, sig); err != nil {
			return nil, err
		}
		return sig, nil

	case AlgMLDSA65:
		var sk mldsa65.PrivateKey
		if err := sk.UnmarshalBinary(privKey); err != nil {
			return nil, fmt.Errorf("%w: %v", ErrInvalidKeySize, err)
		}
		sig := make([]byte, mldsa65.SignatureSize)
		if err := mldsa65.SignTo(&sk, msg, c, false, sig); err != nil {
			return nil, err
		}
		return sig, nil

	case AlgSLHDSASHA2128s:
		sk := slhdsa.PrivateKey{ID: slhdsa.SHA2_128s}
		if err := sk.UnmarshalBinary(privKey); err != nil {
			return nil, fmt.Errorf("%w: %v", ErrInvalidKeySize, err)
		}
		return slhdsa.SignDeterministic(&sk, slhdsa.NewMessage(msg), c)

	default:
		return nil, fmt.Errorf("%w: 0x%02x", ErrUnsupportedAlgorithm, byte(alg))
	}
}

// Verify checks a domain-separated post-quantum signature over msg using pubKey.
// If ctx is empty, DefaultContext is used.
func Verify(alg AlgorithmID, pubKey, msg, sig, ctx []byte) (bool, error) {
	c, err := resolveContext(ctx)
	if err != nil {
		return false, err
	}
	switch alg {
	case AlgMLDSA44:
		var pk mldsa44.PublicKey
		if err := pk.UnmarshalBinary(pubKey); err != nil {
			return false, fmt.Errorf("%w: %v", ErrInvalidKeySize, err)
		}
		if len(sig) != mldsa44.SignatureSize {
			return false, nil
		}
		return mldsa44.Verify(&pk, msg, c, sig), nil

	case AlgMLDSA65:
		var pk mldsa65.PublicKey
		if err := pk.UnmarshalBinary(pubKey); err != nil {
			return false, fmt.Errorf("%w: %v", ErrInvalidKeySize, err)
		}
		if len(sig) != mldsa65.SignatureSize {
			return false, nil
		}
		return mldsa65.Verify(&pk, msg, c, sig), nil

	case AlgSLHDSASHA2128s:
		pk := slhdsa.PublicKey{ID: slhdsa.SHA2_128s}
		if err := pk.UnmarshalBinary(pubKey); err != nil {
			return false, fmt.Errorf("%w: %v", ErrInvalidKeySize, err)
		}
		return slhdsa.Verify(&pk, slhdsa.NewMessage(msg), sig, c), nil

	default:
		return false, fmt.Errorf("%w: 0x%02x", ErrUnsupportedAlgorithm, byte(alg))
	}
}
