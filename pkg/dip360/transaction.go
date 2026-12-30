package dip360

import (
	"crypto/sha256"
	"encoding/binary"
	"errors"
)

var (
	ErrWire   = errors.New("dip360: malformed native transaction")
	ErrCoin   = errors.New("dip360: invalid, missing or repeated spent output")
	ErrValue  = errors.New("dip360: invalid transaction amounts")
	ErrWeight = errors.New("dip360: transaction exceeds weight budget")
)

// OutPoint contains the 32-byte hash in wire order and little-endian vout.
type OutPoint [36]byte

// Coin is the trusted amount and native script of one unspent output.
type Coin struct {
	Koinu        uint64
	ScriptPubKey []byte
}

// Cost is returned only on full success. Weight is in WU, Units use draft prices.
type Cost struct{ Weight, Units, FeeKoinu uint64 }

const (
	maxWeight = 4_000_000 // experiment ceiling, not an activation rule
	maxMoney  = 10_000_000_000 * 100_000_000
)

type cursor []byte

func (c *cursor) take(n int) []byte {
	if n < 0 || n > len(*c) {
		return nil
	}
	b := (*c)[:n:n]
	*c = (*c)[n:]
	return b
}

// All lengths are bounded by the wire ceiling, so ff can never be minimal.
func (c *cursor) size() int {
	p := c.take(1)
	if p == nil {
		return -1
	}
	switch p[0] {
	case 253:
		if b := c.take(2); b != nil {
			if n := binary.LittleEndian.Uint16(b); n >= 253 {
				return int(n)
			}
		}
	case 254:
		if b := c.take(4); b != nil {
			if n := binary.LittleEndian.Uint32(b); n > 65535 && n <= maxWeight {
				return int(n)
			}
		}
	case 255:
		return -1
	default:
		return int(p[0])
	}
	return -1
}

type spend struct {
	point OutPoint
	coin  Coin
	seq   uint32
}

// VerifyTransaction checks one canonical SegWit serialization. Every input
// must spend the selected native envelope. The caller supplies an immutable
// trusted UTXO view and the remaining weight and draft verification budgets.
// Chain eligibility, maturity, finality and block accounting stay external.
func VerifyTransaction(v Version, raw []byte, coins map[OutPoint]Coin, weight, units uint64) (Cost, error) {
	if len(raw) > maxWeight || uint64(len(raw)) > weight {
		return Cost{}, ErrWeight
	}
	if len(raw) < 12 || raw[4] != 0 || raw[5] != 1 {
		return Cost{}, ErrWire
	}
	c := cursor(raw[6:])
	n := c.size()
	// Every allowed spend needs a signature exceeding 2,000 bytes.
	if n < 1 || n > len(c)/2000 {
		return Cost{}, ErrWire
	}
	prev := make([]spend, n)
	seen := make(map[OutPoint]bool, n)
	var total uint64
	var null OutPoint
	binary.LittleEndian.PutUint32(null[32:], ^uint32(0))
	for i := range prev {
		b := c.take(41)
		if b == nil || b[36] != 0 {
			return Cost{}, ErrWire
		}
		point := OutPoint(b[:36])
		coin, ok := coins[point]
		if !ok || point == null || seen[point] || len(coin.ScriptPubKey) != 34 {
			return Cost{}, ErrCoin
		}
		seen[point] = true
		if coin.Koinu > maxMoney-total {
			return Cost{}, ErrValue
		}
		total += coin.Koinu
		prev[i] = spend{point, coin, binary.LittleEndian.Uint32(b[37:])}
	}
	m := c.size()
	if m < 1 || m > len(c)/9 {
		return Cost{}, ErrWire
	}
	start := len(raw) - len(c)
	single := make([][]byte, min(n, m))
	for i := 0; i < m; i++ {
		pos := len(raw) - len(c)
		amount := c.take(8)
		scriptLen := c.size()
		if amount == nil || c.take(scriptLen) == nil {
			return Cost{}, ErrWire
		}
		value := binary.LittleEndian.Uint64(amount)
		if value > total {
			return Cost{}, ErrValue
		}
		total -= value
		if i < len(single) {
			single[i] = raw[pos : len(raw)-len(c)]
		}
	}
	end := len(raw) - len(c)
	// Stripped size omits marker and flag and includes locktime.
	wu := uint64(len(raw) + 3*(end-2+4))
	if wu > weight || wu > maxWeight {
		return Cost{}, ErrWeight
	}
	inputs := make([]Input, n)
	for i, p := range prev {
		if c.size() != 3 {
			return Cost{}, ErrStack
		}
		stack := make([][]byte, 3)
		for j := range stack {
			size := c.size()
			stack[j] = c.take(size)
			if len(stack[j]) == 0 {
				return Cost{}, ErrStack
			}
		}
		inputs[i] = Input{
			ScriptPubKey: p.coin.ScriptPubKey, Witness: stack,
			HashType: stack[0][len(stack[0])-1], Index: uint32(i),
			InputCount: uint32(n), OutputCount: uint32(m),
		}
	}
	if len(c) != 4 {
		return Cost{}, ErrWire
	}
	used, err := preflight(v, inputs, units)
	if err != nil {
		return Cost{}, err
	}
	cache := summarize(prev, raw[start:end])
	for i, p := range prev {
		var out []byte
		if i < len(single) {
			out = single[i]
		}
		inputs[i].Digest = cache.digest(raw[:4], c, p, uint32(i), inputs[i].HashType, out)
	}
	if err := verifyInputs(inputs); err != nil {
		return Cost{}, err
	}
	return Cost{wu, used, total}, nil
}

type summary struct{ points, amounts, scripts, sequences, outputs [32]byte }

func summarize(inputs []spend, outputs []byte) summary {
	points, amounts, scripts, sequences := sha256.New(), sha256.New(), sha256.New(), sha256.New()
	var b [8]byte
	for _, in := range inputs {
		points.Write(in.point[:])
		binary.LittleEndian.PutUint64(b[:], in.coin.Koinu)
		amounts.Write(b[:])
		scripts.Write([]byte{34})
		scripts.Write(in.coin.ScriptPubKey)
		binary.LittleEndian.PutUint32(b[:4], in.seq)
		sequences.Write(b[:4])
	}
	return summary{[32]byte(points.Sum(nil)), [32]byte(amounts.Sum(nil)), [32]byte(scripts.Sum(nil)), [32]byte(sequences.Sum(nil)), sha256.Sum256(outputs)}
}

// External tagged-hash format from the C++ prototype referenced by #4139.
// Direct native scriptCode is the length-prefixed 34-byte spent program.
func (s summary) digest(version, lock []byte, p spend, index uint32, kind byte, output []byte) [32]byte {
	tag := sha256.Sum256([]byte("DogecoinPQSighash"))
	h := sha256.New()
	h.Write(tag[:])
	h.Write(tag[:])
	h.Write([]byte{0, kind})
	h.Write(version)
	h.Write(lock)
	if kind&0x80 == 0 {
		h.Write(s.points[:])
		h.Write(s.amounts[:])
		h.Write(s.scripts[:])
		h.Write(s.sequences[:])
	}
	if kind&3 == 1 {
		h.Write(s.outputs[:])
	}
	h.Write([]byte{0})
	script := append([]byte{34}, p.coin.ScriptPubKey...)
	if kind&0x80 != 0 {
		h.Write(p.point[:])
		h.Write(binary.LittleEndian.AppendUint64(nil, p.coin.Koinu))
		h.Write(script)
		h.Write(binary.LittleEndian.AppendUint32(nil, p.seq))
	} else {
		h.Write(binary.LittleEndian.AppendUint32(nil, index))
	}
	if kind&3 == 3 {
		one := sha256.Sum256(output)
		h.Write(one[:])
	}
	code := sha256.Sum256(script)
	h.Write(code[:])
	return [32]byte(h.Sum(nil))
}
