package checksigpq

import (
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

type input struct{ point, script, sequence []byte }
type transaction struct {
	version, locktime, outputs, single []byte
	inputs                             []input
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

func parseTx(raw []byte, index int, prev []Prevout) (transaction, error) {
	var tx transaction
	if len(raw) > maxBytes || index < 0 || index >= len(prev) {
		return tx, ErrTransaction
	}
	r := cursor(raw)
	tx.version = r.take(4)
	n := r.size()
	if n != len(prev) || n > len(r)/41 {
		return tx, ErrTransaction
	}
	tx.inputs = make([]input, n)
	budget := maxBytes
	for i, p := range prev {
		if p.Koinu < 0 || len(p.ScriptPubKey) > budget {
			return tx, ErrTransaction
		}
		budget -= len(p.ScriptPubKey)
		in := &tx.inputs[i]
		in.point = r.take(36)
		in.script = r.take(r.size())
		in.sequence = r.take(4)
		if in.sequence == nil {
			return tx, ErrTransaction
		}
	}
	m := r.size()
	if m < 1 || m > len(r)/9 {
		return tx, ErrTransaction
	}
	outputs := r
	for i := 0; i < m; i++ {
		start := r
		r.take(8)
		if r.take(r.size()) == nil {
			return tx, ErrTransaction
		}
		if i == index {
			tx.single = start[:len(start)-len(r)]
		}
	}
	tx.outputs = outputs[:len(outputs)-len(r)]
	tx.locktime = r.take(4)
	if tx.locktime == nil || len(r) != 0 {
		return tx, ErrTransaction
	}
	return tx, nil
}

var le = binary.LittleEndian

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

// digest implements the pinned DogecoinPQSighash for one selected input.
// For P2SH the spent scriptPubKey and the executed scriptCode differ.
func (tx transaction) digest(index int, prev []Prevout, code []byte, kind byte) ([32]byte, error) {
	mode := kind & 0x7f
	if mode < 1 || mode > 3 || (mode == 3 && tx.single == nil) {
		return [32]byte{}, ErrTransaction
	}
	anyone := kind&0x80 != 0
	tag := sha256.Sum256([]byte("DogecoinPQSighash"))
	h := sha256.New()
	addHash := func(b []byte) { d := sha256.Sum256(b); h.Write(d[:]) }
	h.Write(tag[:])
	h.Write(tag[:])
	h.Write([]byte{0, kind})
	h.Write(tx.version)
	h.Write(tx.locktime)
	if !anyone {
		points, amounts, scripts, seq := sha256.New(), sha256.New(), sha256.New(), sha256.New()
		for i, in := range tx.inputs {
			points.Write(in.point)
			amounts.Write(le.AppendUint64(nil, uint64(prev[i].Koinu)))
			scripts.Write(encodedScript(prev[i].ScriptPubKey))
			seq.Write(in.sequence)
		}
		h.Write(points.Sum(nil))
		h.Write(amounts.Sum(nil))
		h.Write(scripts.Sum(nil))
		h.Write(seq.Sum(nil))
	}
	if mode == 1 {
		addHash(tx.outputs)
	}
	h.Write([]byte{0})
	if anyone {
		in := tx.inputs[index]
		h.Write(in.point)
		h.Write(le.AppendUint64(nil, uint64(prev[index].Koinu)))
		h.Write(encodedScript(prev[index].ScriptPubKey))
		h.Write(in.sequence)
	} else {
		h.Write(le.AppendUint32(nil, uint32(index)))
	}
	if mode == 3 {
		addHash(tx.single)
	}
	addHash(encodedScript(code))
	return [32]byte(h.Sum(nil)), nil
}
