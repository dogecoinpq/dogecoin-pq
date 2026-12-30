package checksigpq

import (
	"bytes"
	"crypto/sha256"
	"crypto/subtle"
	"errors"

	"golang.org/x/crypto/ripemd160"
)

// ErrTemplate means the input does not match a supported canonical script pair.
var ErrTemplate = errors.New("checksigpq: malformed or unsupported draft script template")

// VerifyInput checks one canonical bare or P2SH input of a non-witness
// transaction under the pinned draft. It reconstructs the digest from raw
// transaction bytes and caller-supplied prevouts. It does not check other
// signatures, amounts against the chain, activation, or block validity.
//
// For multi-input transactions, prefer ParseTransaction followed by
// (*ParsedTx).VerifyInputs (or VerifyInputs) so aggregate transaction digests
// are computed once in O(N) time instead of once per input.
func VerifyInput(raw []byte, index int, prev []Prevout) error {
	tx, err := ParseTransaction(raw, prev)
	if err != nil {
		return err
	}
	return tx.VerifyInput(index)
}

// VerifyInputs parses raw and prev once, caches the shared DogecoinPQSighash
// aggregate digests, and verifies every selected input index in order.
// Empty, duplicate, or out-of-range indices are rejected with ErrTransaction.
func VerifyInputs(raw []byte, prev []Prevout, indices []int) error {
	tx, err := ParseTransaction(raw, prev)
	if err != nil {
		return err
	}
	return tx.VerifyInputs(indices)
}

// VerifyInputs verifies every selected input index on a pre-parsed transaction
// using its shared O(N) aggregate hash cache.
func (tx *ParsedTx) VerifyInputs(indices []int) error {
	if tx == nil || len(indices) == 0 {
		return ErrTransaction
	}
	seen := make([]bool, len(tx.inputs))
	for _, idx := range indices {
		if idx < 0 || idx >= len(tx.inputs) || seen[idx] {
			return ErrTransaction
		}
		seen[idx] = true
	}
	for _, idx := range indices {
		if err := tx.VerifyInput(idx); err != nil {
			return err
		}
	}
	return nil
}

// VerifyInput checks one canonical bare or P2SH input on a pre-parsed
// transaction using its shared DogecoinPQSighash aggregate digest cache.
func (tx *ParsedTx) VerifyInput(index int) error {
	if tx == nil || index < 0 || index >= len(tx.inputs) {
		return ErrTransaction
	}
	code := tx.prev[index].ScriptPubKey
	script := tx.inputs[index].script
	if len(code) == 23 && code[0] == 0xa9 && code[1] == 20 && code[22] == 0x87 {
		// The standard redeem script is a final direct push of 41, 44 or 45 bytes.
		var found bool
		for _, n := range []int{41, 44, 45} {
			pos := len(script) - 1 - n
			if pos < 0 || int(script[pos]) != n {
				continue
			}
			redeem := script[pos+1:]
			sum := sha256.Sum256(redeem)
			h := ripemd160.New()
			h.Write(sum[:])
			if subtle.ConstantTimeCompare(h.Sum(nil), code[2:22]) == 1 {
				code, script, found = redeem, script[:pos], true
				break
			}
		}
		if !found {
			return ErrTemplate
		}
	}
	if len(code) < 35 || code[0] != 33 || code[34] != 0xb8 {
		return ErrTemplate
	}
	keySize, sigSize, err := sizes(draftID(code[1]))
	if err != nil {
		return err
	}
	items := 1 + (keySize+519)/520 + (sigSize+1+519)/520
	tail := bytes.Repeat([]byte{0x6d}, items/2) // OP_2DROP
	if items%2 == 1 {
		tail = append(tail, 0x75) // OP_DROP
	}
	if !bytes.Equal(code[35:], append(tail, 0x51)) {
		return ErrTemplate
	}
	r := cursor(script)
	sig := r.chunks(sigSize + 1)
	key := r.chunks(keySize)
	if sig == nil || key == nil || len(r) != 0 {
		return ErrTemplate
	}
	digest, err := tx.digest(index, code, sig[sigSize])
	if err != nil {
		return err
	}
	return Verify(code[1:34], digest, key, sig[:sigSize])
}

// chunks reads exactly one signature or key run. All supported profiles
// have final pieces longer than one byte, so no numeric pushes are needed.
func (r *cursor) chunks(length int) []byte {
	out := make([]byte, 0, length)
	for len(out) < length {
		n := min(520, length-len(out))
		var prefix []byte
		switch {
		case n <= 75:
			prefix = []byte{byte(n)}
		case n <= 255:
			prefix = []byte{0x4c, byte(n)}
		default:
			prefix = le.AppendUint16([]byte{0x4d}, uint16(n))
		}
		if !bytes.Equal(r.take(len(prefix)), prefix) {
			return nil
		}
		b := r.take(n)
		if b == nil {
			return nil
		}
		out = append(out, b...)
	}
	return out
}
