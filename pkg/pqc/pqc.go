// Package pqc provides unified, domain-separated NIST Post-Quantum Cryptography
// (FIPS 204 ML-DSA, FIPS 205 SLH-DSA) and Hybrid (secp256k1 + ML-DSA-44)
// primitives for Dogecoin post-quantum research.
package pqc

import (
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"fmt"
	"strings"

	"github.com/cloudflare/circl/sign/mldsa/mldsa44"
	"github.com/cloudflare/circl/sign/mldsa/mldsa65"
	"github.com/cloudflare/circl/sign/slhdsa"
	"github.com/decred/dcrd/dcrec/secp256k1/v4"
	"github.com/decred/dcrd/dcrec/secp256k1/v4/ecdsa"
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

	// AlgHybridSecp256k1MLDSA44 combines classical secp256k1 ECDSA (compressed 33B pubkey,
	// canonical low-S compact 64B R||S signature) with NIST FIPS 204 ML-DSA-44.
	// Recommended transition default: never weaker than legacy ECDSA while quantum-safe today.
	AlgHybridSecp256k1MLDSA44 AlgorithmID = 0x11
)

const (
	// DefaultContext is the domain-separation context string passed to FIPS 204 / FIPS 205
	// and Hybrid signing/verification to prevent cross-protocol signature replay.
	DefaultContext = "dogecoin-pq:v1"

	// HybridECDSADomain domain-separates the secp256k1 ECDSA prehash inside AlgHybridSecp256k1MLDSA44.
	HybridECDSADomain = "dogecoin-pq:hybrid-ecdsa:v1"

	secp256k1PubKeySize  = 33
	secp256k1PrivKeySize = 32
	secp256k1SigSize     = 64
	slhdsa128sPubSize    = 32
	slhdsa128sPrivSize   = 64
	slhdsa128sSigSize    = 7856
)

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
	SigOpsWeight  int         `json:"sigops_weight"`
}

// KeyPair holds raw serialized public and private keys for a given AlgorithmID.
type KeyPair struct {
	Algorithm  AlgorithmID
	PublicKey  []byte
	PrivateKey []byte
}

// Supported returns all implemented algorithms in recommended order.
func Supported() []AlgorithmID {
	return []AlgorithmID{
		AlgHybridSecp256k1MLDSA44,
		AlgMLDSA44,
		AlgMLDSA65,
		AlgSLHDSASHA2128s,
	}
}

// ParseAlgorithm parses a human-readable algorithm name (case-insensitive).
func ParseAlgorithm(name string) (AlgorithmID, error) {
	switch strings.ToLower(strings.TrimSpace(name)) {
	case "hybrid-mldsa44", "hybrid", "secp256k1+mldsa44", "secp256k1-mldsa44":
		return AlgHybridSecp256k1MLDSA44, nil
	case "mldsa44", "ml-dsa-44", "dilithium2":
		return AlgMLDSA44, nil
	case "mldsa65", "ml-dsa-65", "dilithium3":
		return AlgMLDSA65, nil
	case "slhdsa128s", "slh-dsa-128s", "slh-dsa-sha2-128s", "sphincs+":
		return AlgSLHDSASHA2128s, nil
	default:
		return 0, fmt.Errorf("%w: %q (supported: hybrid-mldsa44, mldsa44, mldsa65, slhdsa128s)", ErrUnsupportedAlgorithm, name)
	}
}

// SpecOf returns the static specification of an implemented algorithm.
func SpecOf(alg AlgorithmID) (Spec, error) {
	switch alg {
	case AlgHybridSecp256k1MLDSA44:
		return Spec{
			ID:            AlgHybridSecp256k1MLDSA44,
			Name:          "Hybrid-secp256k1+ML-DSA-44",
			Standard:      "ECDSA + FIPS 204",
			SecurityBasis: "secp256k1 ECDLP AND Module-LWE Lattice",
			NISTLevel:     2,
			PubKeyBytes:   secp256k1PubKeySize + mldsa44.PublicKeySize,
			PrivKeyBytes:  secp256k1PrivKeySize + mldsa44.PrivateKeySize,
			SigBytes:      secp256k1SigSize + mldsa44.SignatureSize,
			SigOpsWeight:  2,
		}, nil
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
			SigOpsWeight:  1,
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
			SigOpsWeight:  2,
		}, nil
	case AlgSLHDSASHA2128s:
		return Spec{
			ID:            AlgSLHDSASHA2128s,
			Name:          "SLH-DSA-SHA2-128s",
			Standard:      "NIST FIPS 205",
			SecurityBasis: "Stateless Hash-Based (SHA-256)",
			NISTLevel:     1,
			PubKeyBytes:   slhdsa128sPubSize,
			PrivKeyBytes:  slhdsa128sPrivSize,
			SigBytes:      slhdsa128sSigSize,
			SigOpsWeight:  3,
		}, nil
	default:
		return Spec{}, fmt.Errorf("%w: 0x%02x", ErrUnsupportedAlgorithm, byte(alg))
	}
}

// GenerateKey generates a fresh cryptographically secure keypair for alg.
func GenerateKey(alg AlgorithmID) (*KeyPair, error) {
	switch alg {
	case AlgHybridSecp256k1MLDSA44:
		ecSK, err := secp256k1.GeneratePrivateKeyFromRand(rand.Reader)
		if err != nil {
			return nil, err
		}
		pqPK, pqSK, err := mldsa44.GenerateKey(rand.Reader)
		if err != nil {
			return nil, err
		}
		pqPub, err := pqPK.MarshalBinary()
		if err != nil {
			return nil, err
		}
		pqPriv, err := pqSK.MarshalBinary()
		if err != nil {
			return nil, err
		}
		ecPub := ecSK.PubKey().SerializeCompressed()
		ecPriv := ecSK.Serialize()

		pub := make([]byte, 0, secp256k1PubKeySize+len(pqPub))
		pub = append(pub, ecPub...)
		pub = append(pub, pqPub...)

		priv := make([]byte, 0, secp256k1PrivKeySize+len(pqPriv))
		priv = append(priv, ecPriv...)
		priv = append(priv, pqPriv...)
		return &KeyPair{Algorithm: alg, PublicKey: pub, PrivateKey: priv}, nil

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

func hybridECDSADigest(ctx, msg []byte) [32]byte {
	h := sha256.New()
	h.Write([]byte(HybridECDSADomain))
	h.Write([]byte{0x00, byte(len(ctx))})
	h.Write(ctx)
	h.Write(msg)
	var out [32]byte
	copy(out[:], h.Sum(nil))
	return out
}

// Sign produces a domain-separated post-quantum signature over msg using privKey.
// If ctx is empty, DefaultContext is used.
func Sign(alg AlgorithmID, privKey, msg, ctx []byte) ([]byte, error) {
	c, err := resolveContext(ctx)
	if err != nil {
		return nil, err
	}
	switch alg {
	case AlgHybridSecp256k1MLDSA44:
		if len(privKey) != secp256k1PrivKeySize+mldsa44.PrivateKeySize {
			return nil, fmt.Errorf("%w: hybrid privkey len %d, want %d", ErrInvalidKeySize, len(privKey), secp256k1PrivKeySize+mldsa44.PrivateKeySize)
		}
		var scalar secp256k1.ModNScalar
		if overflow := scalar.SetByteSlice(privKey[:secp256k1PrivKeySize]); overflow || scalar.IsZero() {
			return nil, fmt.Errorf("%w: invalid secp256k1 scalar", ErrInvalidKeySize)
		}
		ecSK := secp256k1.NewPrivateKey(&scalar)
		var pqSK mldsa44.PrivateKey
		if err := pqSK.UnmarshalBinary(privKey[secp256k1PrivKeySize:]); err != nil {
			return nil, fmt.Errorf("%w: %v", ErrInvalidKeySize, err)
		}

		digest := hybridECDSADigest(c, msg)
		ecSig := ecdsa.Sign(ecSK, digest[:]) // RFC 6979 deterministic, canonical low-S
		r := ecSig.R()
		s := ecSig.S()

		sig := make([]byte, secp256k1SigSize+mldsa44.SignatureSize)
		rBytes := r.Bytes()
		sBytes := s.Bytes()
		copy(sig[0:32], rBytes[:])
		copy(sig[32:64], sBytes[:])
		if err := mldsa44.SignTo(&pqSK, msg, c, false, sig[secp256k1SigSize:]); err != nil {
			return nil, err
		}
		return sig, nil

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
	case AlgHybridSecp256k1MLDSA44:
		if len(pubKey) != secp256k1PubKeySize+mldsa44.PublicKeySize {
			return false, fmt.Errorf("%w: hybrid pubkey len %d, want %d", ErrInvalidKeySize, len(pubKey), secp256k1PubKeySize+mldsa44.PublicKeySize)
		}
		ecPubBytes := pubKey[:secp256k1PubKeySize]
		if ecPubBytes[0] != 0x02 && ecPubBytes[0] != 0x03 {
			return false, fmt.Errorf("%w: secp256k1 pubkey must be 33-byte compressed", ErrInvalidKeySize)
		}
		ecPK, err := secp256k1.ParsePubKey(ecPubBytes)
		if err != nil {
			return false, fmt.Errorf("%w: %v", ErrInvalidKeySize, err)
		}
		var pqPK mldsa44.PublicKey
		if err := pqPK.UnmarshalBinary(pubKey[secp256k1PubKeySize:]); err != nil {
			return false, fmt.Errorf("%w: %v", ErrInvalidKeySize, err)
		}
		if len(sig) != secp256k1SigSize+mldsa44.SignatureSize {
			return false, nil
		}
		var r, s secp256k1.ModNScalar
		if r.SetByteSlice(sig[0:32]) || s.SetByteSlice(sig[32:64]) {
			return false, nil
		}
		if r.IsZero() || s.IsZero() || s.IsOverHalfOrder() {
			// Enforce canonical low-S to prevent ECDSA signature malleability.
			return false, nil
		}
		digest := hybridECDSADigest(c, msg)
		ecOK := ecdsa.NewSignature(&r, &s).Verify(digest[:], ecPK)
		pqOK := mldsa44.Verify(&pqPK, msg, c, sig[secp256k1SigSize:])
		return ecOK && pqOK, nil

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
		if len(sig) != slhdsa128sSigSize {
			return false, nil
		}
		return slhdsa.Verify(&pk, slhdsa.NewMessage(msg), sig, c), nil

	default:
		return false, fmt.Errorf("%w: 0x%02x", ErrUnsupportedAlgorithm, byte(alg))
	}
}
