// Package dip360 is a read-only witness experiment for Dogecoin discussion
// 4139. It has no signing, wallet or activation path.
// Its foreign algorithm numbers and costs are private to this package.
package dip360

import (
	"crypto/sha256"
	"crypto/subtle"
	"errors"
	"fmt"

	"github.com/cloudflare/circl/sign/mldsa/mldsa44"
	"github.com/cloudflare/circl/sign/mldsa/mldsa87"
	"github.com/cloudflare/circl/sign/slhdsa"
)

// Version selects exactly one envelope. Never infer the enabled rules from
// an untrusted spend. Both use the author's proposed pure, empty-context mode.
type Version byte

const (
	OriginalV2 Version = 2
	ProposedV3 Version = 3
)

var (
	ErrEnvelope   = errors.New("dip360: wrong witness program or nonempty scriptSig")
	ErrStack      = errors.New("dip360: invalid witness shape or length")
	ErrAlgorithm  = errors.New("dip360: unsupported algorithm")
	ErrHashType   = errors.New("dip360: invalid signing scope")
	ErrCommitment = errors.New("dip360: public key commitment mismatch")
	ErrBudget     = errors.New("dip360: verification budget exceeded")
	ErrSignature  = errors.New("dip360: signature rejected")
)

// Input is one decoded native witness with trusted transaction context.
// Only Witness and ScriptSig come from the spender. ScriptPubKey comes from
// the spent output. The caller must independently compute Digest for HashType
// and this exact transaction, input, prevouts and witness version.
type Input struct {
	ScriptPubKey, ScriptSig        []byte
	Witness                        [][]byte
	Index, InputCount, OutputCount uint32
	HashType                       byte
	Digest                         [32]byte
}

type profile struct {
	keyBytes, sigBytes int
	cost               uint64
}

func inspect(v Version, in Input) (profile, error) {
	if (v != OriginalV2 && v != ProposedV3) || len(in.ScriptSig) != 0 || len(in.ScriptPubKey) != 34 ||
		in.ScriptPubKey[0] != 0x50+byte(v) || in.ScriptPubKey[1] != 32 {
		return profile{}, ErrEnvelope
	}
	if len(in.Witness) != 3 || len(in.Witness[2]) != 1 {
		return profile{}, ErrStack
	}
	var p profile
	switch in.Witness[2][0] {
	case 1:
		p = profile{mldsa44.PublicKeySize, mldsa44.SignatureSize, 3}
	case 2:
		p = profile{mldsa87.PublicKeySize, mldsa87.SignatureSize, 5}
	case 3:
		s := slhdsa.SHA2_128s.Scheme()
		p = profile{s.PublicKeySize(), s.SignatureSize(), 20}
	default:
		return profile{}, ErrAlgorithm
	}
	sig, pk := in.Witness[0], in.Witness[1]
	if len(sig) != p.sigBytes+1 || len(pk) != p.keyBytes {
		return profile{}, ErrStack
	}
	mode := in.HashType & 0x7f
	if in.Index >= in.InputCount || in.OutputCount == 0 || sig[p.sigBytes] != in.HashType ||
		mode < 1 || mode > 3 || (mode == 3 && in.Index >= in.OutputCount) {
		return profile{}, ErrHashType
	}
	return p, nil
}

// VerifyBatch checks a nonempty set under one version and an explicit
// verification-unit limit. Account for the entire set before any expensive
// signature check. There is no draft default block limit.
func VerifyBatch(v Version, inputs []Input, limit uint64) (uint64, error) {
	used, err := preflight(v, inputs, limit)
	if err != nil {
		return 0, err
	}
	if err := verifyInputs(inputs); err != nil {
		return 0, err
	}
	return used, nil
}

func preflight(v Version, inputs []Input, limit uint64) (uint64, error) {
	if len(inputs) == 0 {
		return 0, ErrStack
	}
	var used uint64
	for i, in := range inputs {
		p, err := inspect(v, in)
		if err != nil {
			return 0, fmt.Errorf("input %d: %w", i, err)
		}
		if p.cost > limit-used {
			return 0, ErrBudget
		}
		used += p.cost
	}
	return used, nil
}

func verifyInputs(inputs []Input) error {
	for i, in := range inputs {
		if err := verify(in); err != nil {
			return fmt.Errorf("input %d: %w", i, err)
		}
	}
	return nil
}

func verify(in Input) error {
	sig, pk, id := in.Witness[0], in.Witness[1], in.Witness[2]
	sig = sig[:len(sig)-1]
	// Compare against the external RFC's exact program bytes. This format
	// is never exported as a local key commitment or address constructor.
	h := sha256.New()
	h.Write(id)
	h.Write(pk)
	if subtle.ConstantTimeCompare(in.ScriptPubKey[2:], h.Sum(nil)) != 1 {
		return ErrCommitment
	}
	var ok bool
	switch id[0] {
	case 1:
		var key mldsa44.PublicKey
		ok = key.UnmarshalBinary(pk) == nil && mldsa44.Verify(&key, in.Digest[:], nil, sig)
	case 2:
		var key mldsa87.PublicKey
		ok = key.UnmarshalBinary(pk) == nil && mldsa87.Verify(&key, in.Digest[:], nil, sig)
	case 3:
		key := slhdsa.PublicKey{ID: slhdsa.SHA2_128s}
		ok = key.UnmarshalBinary(pk) == nil && slhdsa.Verify(&key, slhdsa.NewMessage(in.Digest[:]), sig, nil)
	}
	if !ok {
		return ErrSignature
	}
	return nil
}
