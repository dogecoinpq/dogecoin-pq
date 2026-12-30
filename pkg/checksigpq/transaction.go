package checksigpq

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"errors"
)

// Prevout supplies the amount and locking script of an input in wire order.
// The caller is responsible for obtaining these from a trusted chain view.
type Prevout struct {
	Koinu        int64
	ScriptPubKey []byte
}

// ErrTransaction indicates missing prevouts or data outside the parser's scope.
var ErrTransaction = errors.New("checksigpq: invalid or unsupported transaction data")

// These are local resource bounds for this offline reader.
const maxBytes = 1_000_000

var (
	le         = binary.LittleEndian
	sighashTag = sha256.Sum256([]byte("DogecoinPQSighash"))
)

type input struct{ point, script, sequence []byte }

// ParsedTx holds a defensively copied, bounds-checked non-witness transaction
// together with its precomputed O(N) DogecoinPQSighash aggregate digests so
// multiple inputs can be verified without quadratic re-hashing.
type ParsedTx struct {
	version, locktime []byte
	inputs            []input
	prev              []Prevout
	outputs           [][]byte

	hashPoints    [32]byte
	hashAmounts   [32]byte
	hashScripts   [32]byte
	hashSequences [32]byte
	hashOutputs   [32]byte
}

// InputCount returns the number of inputs in the parsed transaction.
func (tx *ParsedTx) InputCount() int {
	if tx == nil {
		return 0
	}
	return len(tx.inputs)
}

// OutputCount returns the number of outputs in the parsed transaction.
func (tx *ParsedTx) OutputCount() int {
	if tx == nil {
		return 0
	}
	return len(tx.outputs)
}

// cursor only accepts minimally encoded CompactSize values up to maxBytes.
type cursor []byte

func (r *cursor) take(n int) []byte {
	if n < 0 || len(*r) < n {
		*r = nil
		return nil
	}
	b := (*r)[:n]
	*r = (*r)[n:]
	return b
}

func (r *cursor) size() int {
	b := r.take(1)
	if b == nil {
		return -1
	}
	switch b[0] {
	case 253:
		if x := r.take(2); x != nil {
			if n := binary.LittleEndian.Uint16(x); n >= 253 {
				return int(n)
			}
		}
	case 254:
		if x := r.take(4); x != nil {
			if n := binary.LittleEndian.Uint32(x); n > 65535 && n <= maxBytes {
				return int(n)
			}
		}
	case 255: // A canonical uint64 length exceeds the input bound.
	default:
		return int(b[0])
	}
	return -1
}

// ParseTransaction parses a non-witness transaction and its aligned prevouts
// once, defensively snapshots caller-owned byte slices, and precomputes the
// shared DogecoinPQSighash aggregate digests for O(N) multi-input verification.
func ParseTransaction(raw []byte, prev []Prevout) (*ParsedTx, error) {
	if len(raw) > maxBytes || len(prev) == 0 {
		return nil, ErrTransaction
	}
	buf := bytes.Clone(raw)
	r := cursor(buf)

	tx := &ParsedTx{}
	tx.version = r.take(4)
	n := r.size()
	if n != len(prev) || n > len(r)/41 {
		return nil, ErrTransaction
	}
	tx.inputs = make([]input, n)
	tx.prev = make([]Prevout, n)
	budget := maxBytes
	for i, p := range prev {
		if p.Koinu < 0 || len(p.ScriptPubKey) > budget {
			return nil, ErrTransaction
		}
		budget -= len(p.ScriptPubKey)
		tx.prev[i] = Prevout{
			Koinu:        p.Koinu,
			ScriptPubKey: bytes.Clone(p.ScriptPubKey),
		}
		in := &tx.inputs[i]
		in.point = r.take(36)
		in.script = r.take(r.size())
		in.sequence = r.take(4)
		if in.sequence == nil {
			return nil, ErrTransaction
		}
	}
	m := r.size()
	if m < 1 || m > len(r)/9 {
		return nil, ErrTransaction
	}
	outputsStart := r
	tx.outputs = make([][]byte, m)
	for i := 0; i < m; i++ {
		start := r
		r.take(8)
		if r.take(r.size()) == nil {
			return nil, ErrTransaction
		}
		tx.outputs[i] = start[:len(start)-len(r)]
	}
	outputsRaw := outputsStart[:len(outputsStart)-len(r)]
	tx.locktime = r.take(4)
	if tx.locktime == nil || len(r) != 0 {
		return nil, ErrTransaction
	}

	points, amounts, scripts, seq := sha256.New(), sha256.New(), sha256.New(), sha256.New()
	var amtBuf [8]byte
	for i, in := range tx.inputs {
		points.Write(in.point)
		le.PutUint64(amtBuf[:], uint64(tx.prev[i].Koinu))
		amounts.Write(amtBuf[:])
		scripts.Write(encodedScript(tx.prev[i].ScriptPubKey))
		seq.Write(in.sequence)
	}
	copy(tx.hashPoints[:], points.Sum(nil))
	copy(tx.hashAmounts[:], amounts.Sum(nil))
	copy(tx.hashScripts[:], scripts.Sum(nil))
	copy(tx.hashSequences[:], seq.Sum(nil))
	tx.hashOutputs = sha256.Sum256(outputsRaw)

	return tx, nil
}

func parseTx(raw []byte, index int, prev []Prevout) (*ParsedTx, error) {
	tx, err := ParseTransaction(raw, prev)
	if err != nil {
		return nil, err
	}
	if index < 0 || index >= len(tx.inputs) {
		return nil, ErrTransaction
	}
	return tx, nil
}

func encodedScript(b []byte) []byte {
	var prefix []byte
	switch {
	case len(b) < 253:
		prefix = []byte{byte(len(b))}
	case len(b) <= 65535:
		prefix = le.AppendUint16([]byte{253}, uint16(len(b)))
	default:
		prefix = le.AppendUint32([]byte{254}, uint32(len(b)))
	}
	return append(prefix, b...)
}

// digest implements the pinned DogecoinPQSighash for one selected input using
// the precomputed O(N) aggregate hashes cached on ParsedTx.
// For P2SH the spent scriptPubKey and the executed scriptCode differ.
func (tx *ParsedTx) digest(index int, code []byte, kind byte) ([32]byte, error) {
	if tx == nil || index < 0 || index >= len(tx.inputs) {
		return [32]byte{}, ErrTransaction
	}
	mode := kind & 0x7f
	if mode < 1 || mode > 3 || (mode == 3 && index >= len(tx.outputs)) {
		return [32]byte{}, ErrTransaction
	}
	anyone := kind&0x80 != 0
	h := sha256.New()
	addHash := func(b []byte) { d := sha256.Sum256(b); h.Write(d[:]) }
	h.Write(sighashTag[:])
	h.Write(sighashTag[:])
	h.Write([]byte{0, kind})
	h.Write(tx.version)
	h.Write(tx.locktime)
	if !anyone {
		h.Write(tx.hashPoints[:])
		h.Write(tx.hashAmounts[:])
		h.Write(tx.hashScripts[:])
		h.Write(tx.hashSequences[:])
	}
	if mode == 1 {
		h.Write(tx.hashOutputs[:])
	}
	h.Write([]byte{0})
	if anyone {
		in := tx.inputs[index]
		h.Write(in.point)
		var amtBuf [8]byte
		le.PutUint64(amtBuf[:], uint64(tx.prev[index].Koinu))
		h.Write(amtBuf[:])
		h.Write(encodedScript(tx.prev[index].ScriptPubKey))
		h.Write(in.sequence)
	} else {
		var idxBuf [4]byte
		le.PutUint32(idxBuf[:], uint32(index))
		h.Write(idxBuf[:])
	}
	if mode == 3 {
		addHash(tx.outputs[index])
	}
	addHash(encodedScript(code))
	return [32]byte(h.Sum(nil)), nil
}
