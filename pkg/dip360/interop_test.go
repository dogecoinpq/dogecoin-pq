package dip360

import (
	"bytes"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"slices"
	"testing"
)

// Public, synthetic spends. Only the fixture generator used ephemeral keys.
type interopVector struct {
	Legacy struct {
		Script string   `json:"script_hex"`
		Hashes []string `json:"sighash_all"`
	} `json:"legacy_control"`
	Version Version       `json:"program_version"`
	Raw     string        `json:"wire_hex"`
	Base    string        `json:"stripped_hex"`
	TxID    string        `json:"txid"`
	WTxID   string        `json:"wtxid"`
	Size    uint64        `json:"bytes"`
	Weight  uint64        `json:"weight"`
	VSize   uint64        `json:"vbytes"`
	Units   uint64        `json:"units"`
	Fee     uint64        `json:"fee_koinu"`
	Prev    []interopCoin `json:"prevouts"`
}
type interopCoin struct {
	Point   string `json:"outpoint_wire"`
	Amount  uint64 `json:"koinu"`
	Program string `json:"script_hex"`
	Digest  string `json:"sighash"`
}

func displayHash(raw []byte) [32]byte {
	h := sha256.Sum256(raw)
	h = sha256.Sum256(h[:])
	slices.Reverse(h[:])
	return h
}

func checkVectorHash(t testing.TB, got [32]byte, want string) {
	t.Helper()
	var expected [32]byte
	if len(want) != 64 {
		t.Fatal("digest length")
	}
	if _, err := hex.Decode(expected[:], []byte(want)); err != nil || subtle.ConstantTimeCompare(got[:], expected[:]) != 1 {
		t.Fatal("digest mismatch")
	}
}

func readInterop(t testing.TB) ([]byte, map[OutPoint]Coin, Cost) {
	t.Helper()
	f, err := os.Open("../../vectors/dip360_interop.json")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	var v interopVector
	dec := json.NewDecoder(f)
	dec.DisallowUnknownFields()
	if err := dec.Decode(&v); err != nil {
		t.Fatal(err)
	}
	if dec.Decode(new(any)) != io.EOF {
		t.Fatal("trailing JSON")
	}
	raw, err := hex.DecodeString(v.Raw)
	if err != nil || len(raw) < 114 || v.Version != ProposedV3 || len(v.Prev) != 2 {
		t.Fatal("fixture layout")
	}
	base, err := hex.DecodeString(v.Base)
	if err != nil || len(base) != 112 || !bytes.Equal(base, bytes.Join([][]byte{raw[:4], raw[6:110], raw[len(raw)-4:]}, nil)) {
		t.Fatal("stripped transaction")
	}
	// Legacy SIGHASH_ALL control uses a separate P2PKH script, with
	// empty scriptSigs except for the input being hashed.
	code, err := hex.DecodeString(v.Legacy.Script)
	if err != nil || len(code) != 25 || len(v.Legacy.Hashes) != 2 {
		t.Fatal("legacy control")
	}
	for i, pos := range []int{41, 82} {
		pre := append(bytes.Clone(base[:pos]), byte(len(code)))
		pre = append(append(pre, code...), base[pos+1:]...)
		first := sha256.Sum256(binary.LittleEndian.AppendUint32(pre, 1))
		checkVectorHash(t, sha256.Sum256(first[:]), v.Legacy.Hashes[i])
	}
	checkVectorHash(t, displayHash(raw), v.WTxID)
	checkVectorHash(t, displayHash(base), v.TxID)
	prev, outs := example(ProposedV3)
	expected := []byte{2, 0, 0, 0, 2}
	coins := make(map[OutPoint]Coin)
	for i, r := range v.Prev {
		p := &prev[i]
		point, err := hex.DecodeString(r.Point)
		if err != nil || !bytes.Equal(point, p.point[:]) || r.Amount != p.coin.Koinu {
			t.Fatal("outpoint or amount")
		}
		p.coin.ScriptPubKey, err = hex.DecodeString(r.Program)
		if err != nil || len(p.coin.ScriptPubKey) != 34 {
			t.Fatal("program")
		}
		coins[p.point] = p.coin
		expected = append(expected, p.point[:]...)
		expected = binary.LittleEndian.AppendUint32(append(expected, 0), p.seq)
	}
	expected = append(append(expected, 2), outs...)
	if !bytes.Equal(base, binary.LittleEndian.AppendUint32(expected, 42)) {
		t.Fatal("base fixture changed")
	}
	cache := summarize(prev, outs)
	for i, p := range prev {
		checkVectorHash(t, cache.digest(base[:4], base[108:], p, uint32(i), 1, nil), v.Prev[i].Digest)
	}
	cost := Cost{v.Weight, v.Units, v.Fee}
	if v.Size != uint64(len(raw)) || v.Weight != v.Size+3*uint64(len(base)) || v.VSize != (v.Weight+3)/4 || v.Units != 8 || v.Fee != 100 {
		t.Fatal("accounting")
	}
	return raw, coins, cost
}

func TestInteropTransaction(t *testing.T) {
	raw, coins, cost := readInterop(t)
	if got, err := VerifyTransaction(ProposedV3, raw, coins, cost.Weight, cost.Units); err != nil || got != cost {
		t.Fatal(got, err)
	}
	reject := func(v Version, b []byte, w, u uint64, want error) {
		t.Helper()
		if got, err := VerifyTransaction(v, b, coins, w, u); !errors.Is(err, want) || got != (Cost{}) {
			t.Fatalf("want %v, got %+v %v", want, got, err)
		}
	}
	reject(OriginalV2, raw, cost.Weight, 8, ErrEnvelope)
	reject(ProposedV3, raw, cost.Weight-1, 8, ErrWeight)
	reject(ProposedV3, raw, cost.Weight, 7, ErrBudget)
	reject(ProposedV3, append(bytes.Clone(raw), 0), cost.Weight+1, 8, ErrWire)
	reject(ProposedV3, raw[:len(raw)-1], cost.Weight, 8, ErrWire)
	// Each stack begins with a count and a three-byte CompactSize.
	for _, off := range []int{114, 114 + 3742} {
		bad := bytes.Clone(raw)
		bad[off] ^= 1
		reject(ProposedV3, bad, cost.Weight, 8, ErrSignature)
	}
	for pt, c := range coins {
		c.Koinu++
		coins[pt] = c
		reject(ProposedV3, raw, cost.Weight, 8, ErrSignature)
		c.Koinu--
		coins[pt] = c
	}
}

func BenchmarkInteropVerify(b *testing.B) {
	raw, coins, cost := readInterop(b)
	b.ReportAllocs()
	b.SetBytes(int64(len(raw)))
	for b.Loop() {
		if got, err := VerifyTransaction(ProposedV3, raw, coins, cost.Weight, cost.Units); err != nil || got != cost {
			b.Fatal(got, err)
		}
	}
}
