package p2mr

import (
	"bytes"
	"crypto/elliptic"
	"encoding/hex"
	"errors"
	"math/big"
	"os"
	"strings"
	"testing"
)

// Public spend-A from the same wallet corpus as the full integration run.
func sample(t testing.TB) ([]byte, OutPoint, Coin) {
	t.Helper()
	data, e := os.ReadFile("testdata/spend-a.txt")
	if e != nil {
		t.Fatal(e)
	}
	fields := strings.Fields(string(data))
	decode := func(i int) []byte {
		b, e := hex.DecodeString(fields[i])
		if e != nil {
			t.Fatal(e)
		}
		return b
	}
	return decode(1), OutPoint(decode(2)), Coin{1_000_000_000, decode(4)}
}

func TestReadOnlySpend(t *testing.T) {
	raw, p, coin := sample(t)
	view := map[OutPoint]Coin{p: coin}
	got, err := VerifyRegtest(raw, view, 120)
	if err != nil || got.FeeKoinu != 10000000 || got.Units != 2650 || len(got.Policies) != 1 || got.Policies[0] != "A" {
		t.Fatal(got, err)
	}
	bad := func(raw []byte, c Coin, want error) {
		t.Helper()
		r, e := VerifyRegtest(raw, map[OutPoint]Coin{p: c}, 120)
		if !errors.Is(e, want) || r.Policies != nil || r.Units != 0 || r.FeeKoinu != 0 {
			t.Fatal(r, e, want)
		}
	}
	if _, e := VerifyRegtest(raw, nil, 120); !errors.Is(e, ErrCoin) {
		t.Fatal(e)
	}
	if _, e := VerifyRegtest(raw, view, 119); !errors.Is(e, ErrInactive) {
		t.Fatal(e)
	}
	tx, err := parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	bad(tx.encode(false), coin, ErrPolicy)
	var null OutPoint
	copy(null[32:], []byte{255, 255, 255, 255})
	tx.inputs[0].point = null
	if _, err := VerifyRegtest(tx.encode(true), map[OutPoint]Coin{null: coin}, 120); !errors.Is(err, ErrCoin) {
		t.Fatal(err)
	}
	bad(raw, Coin{coin.Koinu + 1, coin.Script}, ErrSignature)
	bad(raw, Coin{maxMoney + 1, coin.Script}, ErrValue)
	bad(raw, Coin{1, coin.Script}, ErrValue)
	other := bytes.Clone(coin.Script)
	other[0] = 0x53
	bad(raw, Coin{coin.Koinu, other}, ErrCoin)
	other[0] = 0x52
	other[2] ^= 1
	bad(raw, Coin{coin.Koinu, other}, ErrRoot)
	for _, tc := range []struct {
		name string
		want error
		edit func(*transaction)
	}{
		{"duplicate", ErrCoin, func(x *transaction) { x.inputs = append(x.inputs, x.inputs[0]) }},
		{"legacy-script", ErrPolicy, func(x *transaction) { x.inputs[0].script = []byte{1} }},
		{"control", ErrControl, func(x *transaction) { x.inputs[0].witness[3][0] = 0xd7 }},
		{"reserved", ErrControl, func(x *transaction) { x.inputs[0].witness[3][0] = 0xd5 }},
		{"hash type", ErrPolicy, func(x *transaction) { x.inputs[0].witness[0] = []byte{1} }},
		{"short", ErrPolicy, func(x *transaction) { x.inputs[0].witness[1] = x.inputs[0].witness[1][:199] }},
		{"key", ErrPolicy, func(x *transaction) { x.inputs[0].witness[1][2] ^= 1 }},
		{"high-S", ErrSignature, func(x *transaction) {
			// Preserve mathematical validity to isolate the low-S rule.
			b := x.inputs[0].witness[1][1+67+66:]
			new(big.Int).Sub(elliptic.P521().Params().N, new(big.Int).SetBytes(b)).FillBytes(b)
		}},
		{"item prefix", ErrPolicy, func(x *transaction) { x.inputs[0].witness[1][0] = 1 }},
		{"signature", ErrSignature, func(x *transaction) { x.inputs[0].witness[1][90] ^= 1 }},
		{"sequence", ErrSignature, func(x *transaction) { x.inputs[0].sequence-- }},
		{"version", ErrSignature, func(x *transaction) { x.version++ }},
		{"lock", ErrSignature, func(x *transaction) { x.lock++ }},
		{"output", ErrSignature, func(x *transaction) { x.outputs[0].value-- }},
		{"annex", ErrSignature, func(x *transaction) { x.inputs[0].witness = append(x.inputs[0].witness, []byte{0x50}) }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tx, e := parse(bytes.Clone(raw))
			if e != nil {
				t.Fatal(e)
			}
			tc.edit(tx)
			r, e := VerifyRegtest(tx.encode(true), view, 120)
			if !errors.Is(e, tc.want) || r.Policies != nil {
				t.Fatal(tc.name, r, e)
			}
		})
	}
}

func TestWireBounds(t *testing.T) {
	raw, _, _ := sample(t)
	for i := range raw {
		if _, e := Inspect(raw[:i]); e == nil {
			t.Fatal("accepted truncation", i)
		}
	}
	tx, _ := parse(raw)
	tx.inputs[0].witness = nil
	noWitness := tx.encode(true)
	tx.inputs[0].witness = [][]byte{make([]byte, maxItem+1)}
	bigItem := tx.encode(true)
	for _, b := range [][]byte{append(bytes.Clone(raw), 0), make([]byte, MaxWireBytes+1), noWitness, bigItem,
		append(append(bytes.Clone(raw[:6]), 253, 1, 0), raw[7:]...), append(append(bytes.Clone(raw[:6]), 254, 1, 0, 0, 0), raw[7:]...),
		append(append(bytes.Clone(raw[:4]), 0, 2), raw[6:]...)} {
		if _, e := Inspect(b); !errors.Is(e, ErrWire) {
			t.Fatal("bad framing")
		}
	}
	for _, n := range []int{0, 1, 252, 253, 65535, 65536, MaxWireBytes} {
		r := reader(compact(nil, n))
		if r.size(MaxWireBytes) != n || len(r) != 0 {
			t.Fatal(n)
		}
	}
}

func FuzzInspect(f *testing.F) {
	raw, p, c := sample(f)
	f.Add(raw)
	f.Add([]byte{})
	f.Add(raw[:10])
	f.Fuzz(func(t *testing.T, b []byte) {
		enc, e := Inspect(b)
		if e == nil && !bytes.Equal(b, enc.Wire) {
			t.Fatal("round trip")
		}
		if _, err := VerifyRegtest(b, map[OutPoint]Coin{p: c}, 120); err == nil && e != nil {
			t.Fatal("accepted malformed encoding")
		}
	})
}

func TestPreflightBudget(t *testing.T) {
	raw, _, coin := sample(t)
	tx, e := parse(raw)
	if e != nil {
		t.Fatal(e)
	}
	one := tx.inputs[0]
	tx.inputs = nil
	view := map[OutPoint]Coin{}
	for i := 0; i < 16; i++ {
		one.point[0] = byte(i)
		tx.inputs = append(tx.inputs, one)
		view[one.point] = coin
	}
	// 16 A clauses would cost 42,400 units. Decline before any signature.
	if _, e := VerifyRegtest(tx.encode(true), view, 120); !errors.Is(e, ErrBudget) {
		t.Fatal(e)
	}
}
