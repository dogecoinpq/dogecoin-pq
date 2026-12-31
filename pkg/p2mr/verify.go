package p2mr

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/subtle"
	"encoding/binary"
	"errors"
	"fmt"
	"math/big"
)

// These suite bytes and tagged hashes belong exclusively to the pinned
// external wire profile. Never translate them to local algorithm IDs.
const (
	shrincsID        = 4
	p521ID           = 5
	falconID         = 6
	ActivationHeight = 120 // P2MR-only Regtest fixture schedule
	maxMoney         = 10_000_000_000 * 100_000_000
	maxInputUnits    = 16_000
	maxTxUnits       = 40_000
)

var (
	ErrInactive  = errors.New("p2mr: before fixture activation")
	ErrCoin      = errors.New("p2mr: missing, repeated or invalid prevout")
	ErrValue     = errors.New("p2mr: invalid amounts")
	ErrControl   = errors.New("p2mr: invalid or unsupported control")
	ErrRoot      = errors.New("p2mr: root mismatch")
	ErrPolicy    = errors.New("p2mr: invalid or unsupported policy")
	ErrBudget    = errors.New("p2mr: cost exceeds profile")
	ErrSignature = errors.New("p2mr: invalid signature")
	ErrProvider  = errors.New("p2mr: requires pinned verification build")
)

// Coin must come from an independently trusted Regtest UTXO view.
type Coin struct {
	Koinu  uint64
	Script []byte
}

// Result is returned only after every native input and clause verifies.
type Result struct {
	FeeKoinu uint64
	Units    int64
	Policies []string
}

func tagged(tag string, b []byte) [32]byte {
	t := sha256.Sum256([]byte(tag))
	h := sha256.New()
	h.Write(t[:])
	h.Write(t[:])
	h.Write(b)
	var result [32]byte
	h.Sum(result[:0])
	return result
}

type clause struct {
	suite      byte
	key, sig   []byte
	commitment [32]byte
}

type spend struct {
	root    [32]byte
	annex   []byte
	policy  string
	clauses []clause
	units   int64
}

func shape(suite byte, item []byte) (clause, int, error) {
	var empty clause
	var size, length, cost int
	switch suite {
	case p521ID:
		size, length, cost = 67, 132, 2650
	case falconID:
		size, length, cost = 1793, 1280, 350
	case shrincsID:
		size = 48
		if len(item) <= 1+size {
			return empty, 0, ErrPolicy
		}
		depth := 255 - int(item[1+size])
		if depth == 0 {
			length, cost = 5777, 750
		} else {
			length, cost = 531+min(8, (depth+7)/8)+16*depth, 200
		}
	default:
		return empty, 0, ErrPolicy
	}
	if len(item) != 1+size+length || item[0] != 0 {
		return empty, 0, ErrPolicy
	}
	key := item[1 : 1+size]
	k := tagged("DogePQ/SegWitKey/v1", field([]byte{suite}, key))
	return clause{suite, key, item[1+size:], k}, cost, nil
}

func decodeSpend(w [][]byte, program []byte) (spend, error) {
	var s spend
	if len(w) >= 3 {
		last := w[len(w)-1]
		if len(last) > 0 && last[0] == 0x50 {
			s.annex = last
			w = w[:len(w)-1]
		}
	}
	// A reserved leaf is never a verified signature in this auditor.
	if len(w) < 2 || len(w[len(w)-1]) != 1 || w[len(w)-1][0] != 0xd3 {
		return s, ErrControl
	}
	body := w[len(w)-2]
	s.root = tagged("TapLeaf", field([]byte{0xd2}, body))
	if subtle.ConstantTimeCompare(program, s.root[:]) != 1 {
		return s, ErrRoot
	}
	if len(body) < 2 || body[0] != 0 || len(w[0]) != 0 {
		return s, ErrPolicy
	}
	n := int(body[1])
	if (n != 1 && n != 2) || len(body) != 2+n*35 || len(w) != 3+n {
		return s, ErrPolicy
	}
	if n == 2 {
		if body[2] != shrincsID || body[37] != falconID {
			return s, ErrPolicy
		}
		s.policy = "D"
	} else {
		switch body[2] {
		case p521ID:
			s.policy = "A"
		case shrincsID:
			s.policy = "B"
		case falconID:
			s.policy = "C"
		default:
			return s, ErrPolicy
		}
	}
	for j := 0; j < n; j++ {
		desc := body[2+j*35 : 2+(j+1)*35]
		c, cost, err := shape(desc[0], w[1+j])
		if err != nil || desc[1] != 1 || desc[2] != 1 || subtle.ConstantTimeCompare(c.commitment[:], desc[3:]) != 1 {
			return s, ErrPolicy
		}
		s.units += int64(cost)
		s.clauses = append(s.clauses, c)
	}
	if s.units > maxInputUnits {
		return s, ErrBudget
	}
	return s, nil
}

// Construct the transaction-wide part once. Genesis is in wire order.
// The external tagged hash construction has no local domain separator.
func (tx *transaction) prefix(coins map[OutPoint]Coin) []byte {
	var points, amounts, scripts, sequences, outputs []byte
	for _, in := range tx.inputs {
		coin := coins[in.point]
		points = append(points, in.point[:]...)
		amounts = binary.LittleEndian.AppendUint64(amounts, coin.Koinu)
		scripts = field(scripts, coin.Script)
		sequences = binary.LittleEndian.AppendUint32(sequences, in.sequence)
	}
	for _, out := range tx.outputs {
		outputs = out.encode(outputs)
	}
	b := []byte{0,
		0xa5, 0x73, 0xe9, 0x1c, 0x17, 0x72, 0x07, 0x6c, 0x0d, 0x40, 0xf7, 0x0e, 0x44, 0x08, 0xc8, 0x3a,
		0x31, 0x70, 0x5f, 0x29, 0x6a, 0xe6, 0xe7, 0x62, 0x9d, 0x4a, 0xdc, 0xb5, 0xa3, 0x60, 0x21, 0x3d, 0}
	b = binary.LittleEndian.AppendUint32(b, tx.version)
	b = binary.LittleEndian.AppendUint32(b, tx.lock)
	for _, buf := range [][]byte{points, amounts, scripts, sequences, outputs} {
		h := sha256.Sum256(buf)
		b = append(b, h[:]...)
	}
	return b
}

func (s spend) digest(prefix []byte, index int) [32]byte {
	kind := byte(2)
	if s.annex != nil {
		kind = 3
	}
	b := append(prefix[:len(prefix):len(prefix)], kind)
	b = binary.LittleEndian.AppendUint32(b, uint32(index))
	if s.annex != nil {
		h := sha256.Sum256(field(nil, s.annex))
		b = append(b, h[:]...)
	}
	b = append(b, s.root[:]...)
	b = append(b, 0, 255, 255, 255, 255)
	return tagged("DogePQ/SegWitSpend/v1", append(b, s.root[:]...))
}

func (c clause) digest(d [32]byte, index int) [32]byte {
	b := append([]byte{c.suite, byte(index)}, c.commitment[:]...)
	return tagged("DogePQ/SegWitSign/v1", append(b, d[:]...))
}

func (c clause) verify(msg [32]byte) error {
	if c.suite != p521ID {
		return verifyPQ(c, msg)
	}
	curve := elliptic.P521()
	x, y := elliptic.UnmarshalCompressed(curve, c.key)
	if x == nil {
		return ErrSignature
	}
	r := new(big.Int).SetBytes(c.sig[:66])
	s := new(big.Int).SetBytes(c.sig[66:])
	half := new(big.Int).Rsh(curve.Params().N, 1)
	digest := sha512.Sum512(msg[:])
	if s.Cmp(half) > 0 || !ecdsa.Verify(&ecdsa.PublicKey{Curve: curve, X: x, Y: y}, digest[:], r, s) {
		return ErrSignature
	}
	return nil
}

// VerifyRegtest checks pure P2MR spends at a caller-supplied candidate height
// against the P2MR-only fixture schedule. No lookup, script execution,
// chain membership, finality, relay, or block validity is implied.
func VerifyRegtest(raw []byte, coins map[OutPoint]Coin, height uint32) (Result, error) {
	var zero Result
	if height < ActivationHeight {
		return zero, ErrInactive
	}
	tx, err := parse(raw)
	if err != nil {
		return zero, err
	}
	if !tx.witnessed {
		return zero, ErrPolicy
	}
	seen := make(map[OutPoint]bool)
	var null OutPoint
	binary.LittleEndian.PutUint32(null[32:], ^uint32(0))
	var result Result
	plans := make([]spend, len(tx.inputs))
	for i, in := range tx.inputs {
		coin, ok := coins[in.point]
		if !ok || in.point == null || seen[in.point] || len(coin.Script) != 34 || coin.Script[0] != 0x52 || coin.Script[1] != 32 {
			return zero, ErrCoin
		}
		seen[in.point] = true
		if len(in.script) != 0 {
			return zero, ErrPolicy
		}
		if coin.Koinu > maxMoney-result.FeeKoinu {
			return zero, ErrValue
		}
		result.FeeKoinu += coin.Koinu
		plan, e := decodeSpend(in.witness, coin.Script[2:])
		if e != nil {
			return zero, fmt.Errorf("input %d: %w", i, e)
		}
		result.Units += plan.units
		if result.Units > maxTxUnits {
			return zero, ErrBudget
		}
		result.Policies = append(result.Policies, plan.policy)
		plans[i] = plan
	}
	for _, out := range tx.outputs {
		if out.value > result.FeeKoinu {
			return zero, ErrValue
		}
		result.FeeKoinu -= out.value
	}
	prefix := tx.prefix(coins)
	for i, plan := range plans {
		d := plan.digest(prefix, i)
		for j, c := range plan.clauses {
			if e := c.verify(c.digest(d, j)); e != nil {
				return zero, fmt.Errorf("input %d clause %d: %w", i, j, e)
			}
		}
	}
	return result, nil
}
