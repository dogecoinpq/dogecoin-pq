// Package checksigpq checks public signature material for dogecoin/dips PR 12.
// It supports selected input templates, never full Script or chain validation.
// The draft's algorithm bytes are independent of pkg/pqc and pkg/address.
package checksigpq

import (
	"crypto/sha256"
	"crypto/subtle"
	"errors"

	"github.com/cloudflare/circl/sign/mldsa/mldsa44"
	"github.com/cloudflare/circl/sign/mldsa/mldsa87"
	"github.com/cloudflare/circl/sign/slhdsa"
)

const (
	// Revision pins the draft and its upstream spend vectors.
	Revision = "3ca2c1559b1831d9065607731371fc637effe8c7"
	context  = "dogecoin-checksigpq-v1"
)

type draftID byte

const (
	slh128s draftID = 0x02
	ml44    draftID = 0x03
	ml87    draftID = 0x05
)

var (
	ErrCommitment = errors.New("checksigpq: expected a 33-byte draft commitment")
	ErrAlgorithm  = errors.New("checksigpq: unsupported draft algorithm")
	ErrKey        = errors.New("checksigpq: invalid or mismatched public key")
	ErrSignature  = errors.New("checksigpq: invalid signature")
)

// Verify checks algorithm || SHA256(publicKey), then verifies a pure FIPS
// 204/205 signature on the supplied 32-byte digest with the draft context.
// signature excludes the trailing transaction hash-type byte. Reserved and
// unknown algorithms are unsupported even where a script might pass unchecked.
func Verify(commitment []byte, digest [32]byte, publicKey, signature []byte) error {
	if len(commitment) != 33 {
		return ErrCommitment
	}
	id := draftID(commitment[0])
	keyLen, sigLen, err := sizes(id)
	if err != nil {
		return err
	}
	if len(publicKey) != keyLen {
		return ErrKey
	}
	hash := sha256.Sum256(publicKey)
	if subtle.ConstantTimeCompare(hash[:], commitment[1:]) != 1 {
		return ErrKey
	}
	if len(signature) != sigLen {
		return ErrSignature
	}

	ctx := []byte(context)
	var ok bool
	switch id {
	case ml44:
		var key mldsa44.PublicKey
		if err := key.UnmarshalBinary(publicKey); err != nil {
			return ErrKey
		}
		ok = mldsa44.Verify(&key, digest[:], ctx, signature)
	case ml87:
		var key mldsa87.PublicKey
		if err := key.UnmarshalBinary(publicKey); err != nil {
			return ErrKey
		}
		ok = mldsa87.Verify(&key, digest[:], ctx, signature)
	case slh128s:
		key := slhdsa.PublicKey{ID: slhdsa.SHA2_128s}
		if err := key.UnmarshalBinary(publicKey); err != nil {
			return ErrKey
		}
		ok = slhdsa.Verify(&key, slhdsa.NewMessage(digest[:]), signature, ctx)
	}
	if !ok {
		return ErrSignature
	}
	return nil
}

func sizes(id draftID) (int, int, error) {
	var keyLen, sigLen int
	switch id {
	case ml44:
		keyLen, sigLen = mldsa44.PublicKeySize, mldsa44.SignatureSize
	case ml87:
		keyLen, sigLen = mldsa87.PublicKeySize, mldsa87.SignatureSize
	case slh128s:
		scheme := slhdsa.SHA2_128s.Scheme()
		keyLen, sigLen = scheme.PublicKeySize(), scheme.SignatureSize()
	default:
		return 0, 0, ErrAlgorithm
	}
	return keyLen, sigLen, nil
}
