// Package p2mr reads the pinned external P2MR Regtest profile. It has
// no wallet, signing, RPC, relay or block-acceptance entry points.
package p2mr

import (
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"slices"
)

var ErrWire = errors.New("p2mr: malformed or oversized transaction")

// Local reader bounds, not protocol limits. Check before allocation.
const (
	MaxWireBytes = 400_000
	MaxInputs    = 4096
	maxOutputs   = 4096
	maxStack     = 8
	maxItem      = 8192
)

// OutPoint contains a wire-order transaction hash followed by little-endian vout.
type OutPoint [36]byte

type input struct {
	point    OutPoint
	script   []byte
	sequence uint32
	witness  [][]byte
}

type output struct {
	value  uint64
	script []byte
}

type transaction struct {
	version, lock uint32
	inputs        []input
	outputs       []output
	witnessed     bool
}

type reader []byte

func (r *reader) take(n int) []byte {
	if n < 0 || n > len(*r) {
		return nil
	}
	b := (*r)[:n:n]
	*r = (*r)[n:]
	return b
}

// With the local byte limit, a canonical length never needs eight bytes.
func (r *reader) size(limit int) int {
	b := r.take(1)
	if b == nil {
		return -1
	}
	n := uint32(b[0])
	switch n {
	case 255:
		return -1
	case 254:
		x := r.take(4)
		if x == nil {
			return -1
		}
		n = binary.LittleEndian.Uint32(x)
		if n <= 65535 {
			return -1
		}
	case 253:
		x := r.take(2)
		if x == nil {
			return -1
		}
		n = uint32(binary.LittleEndian.Uint16(x))
		if n < 253 {
			return -1
		}
	}
	if n > uint32(limit) {
		return -1
	}
	return int(n)
}

func compact(dst []byte, n int) []byte {
	switch {
	case n < 253:
		return append(dst, byte(n))
	case n <= 65535:
		return binary.LittleEndian.AppendUint16(append(dst, 253), uint16(n))
	default:
		return binary.LittleEndian.AppendUint32(append(dst, 254), uint32(n))
	}
}
func field(dst, b []byte) []byte { return append(compact(dst, len(b)), b...) }

func parse(raw []byte) (*transaction, error) {
	if len(raw) < 10 || len(raw) > MaxWireBytes {
		return nil, ErrWire
	}
	r := reader(raw)
	tx := &transaction{version: binary.LittleEndian.Uint32(r.take(4))}
	if r[0] == 0 {
		if r[1] != 1 {
			return nil, ErrWire
		}
		r.take(2)
		tx.witnessed = true
	}
	n := r.size(MaxInputs)
	if n < 1 || n > len(r)/41 {
		return nil, ErrWire
	}
	tx.inputs = make([]input, n)
	for i := range tx.inputs {
		in := &tx.inputs[i]
		p := r.take(36)
		in.script = r.take(r.size(MaxWireBytes))
		seq := r.take(4)
		if p == nil || in.script == nil || seq == nil {
			return nil, ErrWire
		}
		in.point = OutPoint(p)
		in.sequence = binary.LittleEndian.Uint32(seq)
	}
	n = r.size(maxOutputs)
	if n < 1 || n > len(r)/9 {
		return nil, ErrWire
	}
	tx.outputs = make([]output, n)
	for i := range tx.outputs {
		v := r.take(8)
		s := r.take(r.size(MaxWireBytes))
		if v == nil || s == nil {
			return nil, ErrWire
		}
		tx.outputs[i] = output{binary.LittleEndian.Uint64(v), s}
	}
	if tx.witnessed {
		present := false
		for i := range tx.inputs {
			n = r.size(maxStack)
			if n < 0 || n > len(r) {
				return nil, ErrWire
			}
			present = present || n > 0
			stack := make([][]byte, n)
			for j := range stack {
				stack[j] = r.take(r.size(maxItem))
				if stack[j] == nil {
					return nil, ErrWire
				}
			}
			tx.inputs[i].witness = stack
		}
		if !present {
			return nil, ErrWire
		}
	}
	if len(r) != 4 {
		return nil, ErrWire
	}
	tx.lock = binary.LittleEndian.Uint32(r)
	return tx, nil
}

func (o output) encode(dst []byte) []byte {
	return field(binary.LittleEndian.AppendUint64(dst, o.value), o.script)
}
func (tx *transaction) encode(witness bool) []byte {
	b := binary.LittleEndian.AppendUint32(nil, tx.version)
	if witness && tx.witnessed {
		b = append(b, 0, 1)
	}
	b = compact(b, len(tx.inputs))
	for _, in := range tx.inputs {
		b = append(b, in.point[:]...)
		b = binary.LittleEndian.AppendUint32(field(b, in.script), in.sequence)
	}
	b = compact(b, len(tx.outputs))
	for _, o := range tx.outputs {
		b = o.encode(b)
	}
	if witness && tx.witnessed {
		for _, in := range tx.inputs {
			b = compact(b, len(in.witness))
			for _, w := range in.witness {
				b = field(b, w)
			}
		}
	}
	return binary.LittleEndian.AppendUint32(b, tx.lock)
}

// Encoding contains reconstructed bytes and display-order identifiers.
// It makes no assertion about the contents or validity of the scripts.
type Encoding struct {
	Wire, Stripped []byte
	TxID, WTxID    [32]byte
	Weight         int
}

func displayID(raw []byte) [32]byte {
	h := sha256.Sum256(raw)
	id := sha256.Sum256(h[:])
	slices.Reverse(id[:])
	return id
}

// Inspect reads legacy and witnessed transactions within the reader bounds.
func Inspect(raw []byte) (Encoding, error) {
	tx, e := parse(raw)
	if e != nil {
		return Encoding{}, e
	}
	wire, base := tx.encode(true), tx.encode(false)
	return Encoding{wire, base, displayID(base), displayID(wire), len(base)*3 + len(wire)}, nil
}
