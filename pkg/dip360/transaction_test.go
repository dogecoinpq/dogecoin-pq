package dip360

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"testing"

	"github.com/cloudflare/circl/sign"
	"github.com/cloudflare/circl/sign/mldsa/mldsa44"
	"github.com/cloudflare/circl/sign/mldsa/mldsa87"
	"github.com/cloudflare/circl/sign/slhdsa"
)

var kinds = []byte{1, 2, 3, 129, 130, 131}

// Match the independent C++ digest fixture before substituting real keys.
func example(v Version) ([]spend, []byte) {
	prev := make([]spend, 2)
	var outs []byte
	for i := range prev {
		p := &prev[i]
		copy(p.point[:32], bytes.Repeat([]byte{byte(1 + i)}, 32))
		p.point[32] = byte(3 + i)
		p.seq = uint32(10 + i)
		p.coin = Coin{uint64(100 + i), append([]byte{0x50 + byte(v), 32}, bytes.Repeat([]byte{byte(0x61 + i)}, 32)...)}
		outs = binary.LittleEndian.AppendUint64(outs, uint64(50+i))
		outs = append(outs, 1, byte(0x51+i))
	}
	return prev, outs
}

func TestCPPDigests(t *testing.T) {
	b, err := os.ReadFile("../../vectors/dip360_digest.json")
	if err != nil {
		t.Fatal(err)
	}
	var data struct{ Hashes []string }
	if err = json.Unmarshal(b, &data); err != nil || len(data.Hashes) != 24 {
		t.Fatal("bad digest fixture")
	}
	for _, v := range []Version{OriginalV2, ProposedV3} {
		prev, out := example(v)
		s := summarize(prev, out)
		for i, p := range prev {
			for _, kind := range kinds {
				d := s.digest([]byte{2, 0, 0, 0}, []byte{42, 0, 0, 0}, p, uint32(i), kind, out[i*10:i*10+10])
				want, err := hex.DecodeString(data.Hashes[0])
				if err != nil || !bytes.Equal(d[:], want) {
					t.Fatalf("digest v=%d input=%d kind=%x", v, i, kind)
				}
				data.Hashes = data.Hashes[1:]
			}
		}
	}
}

func signedWire(t testing.TB, v Version, kind byte, ids [2]byte) ([]byte, map[OutPoint]Coin) {
	t.Helper()
	prev, outs := example(v)
	coins := make(map[OutPoint]Coin)
	schemes := []sign.Scheme{nil, mldsa44.Scheme(), mldsa87.Scheme(), slhdsa.SHA2_128s.Scheme()}
	var keys [2]sign.PrivateKey
	var pubs [2][]byte
	raw := []byte{2, 0, 0, 0, 0, 1, 2}
	for i, id := range ids {
		pk, sk, err := schemes[id].GenerateKey()
		if err != nil {
			t.Fatal(err)
		}
		keys[i] = sk
		pubs[i], err = pk.MarshalBinary()
		if err != nil {
			t.Fatal(err)
		}
		commitment := sha256.Sum256(append([]byte{id}, pubs[i]...))
		p := &prev[i]
		copy(p.coin.ScriptPubKey[2:], commitment[:])
		coins[p.point] = p.coin
		raw = append(raw, p.point[:]...)
		raw = append(raw, 0)
		raw = binary.LittleEndian.AppendUint32(raw, p.seq)
	}
	raw = append(raw, 2)
	raw = append(raw, outs...)
	lock := []byte{42, 0, 0, 0}
	cache := summarize(prev, outs)
	for i, id := range ids {
		d := cache.digest(raw[:4], lock, prev[i], uint32(i), kind, outs[i*10:i*10+10])
		sig := schemes[id].Sign(keys[i], d[:], nil)
		raw = append(raw, 3)
		for _, item := range [][]byte{append(sig, kind), pubs[i], {id}} {
			if len(item) < 253 {
				raw = append(raw, byte(len(item)))
			} else {
				raw = append(raw, 253)
				raw = binary.LittleEndian.AppendUint16(raw, uint16(len(item)))
			}
			raw = append(raw, item...)
		}
	}
	return append(raw, lock...), coins
}

func TestNativeTransaction(t *testing.T) {
	for _, v := range []Version{OriginalV2, ProposedV3} {
		for _, k := range kinds {
			raw, coins := signedWire(t, v, k, [2]byte{1, 2})
			wu := uint64(112*3 + len(raw))
			got, err := VerifyTransaction(v, raw, coins, wu, 8)
			if err != nil || got != (Cost{wu, 8, 100}) {
				t.Fatalf("v%d mode %x: %+v %v", v, k, got, err)
			}
			for _, pos := range []int{0, 44, 85, 90, 109, 114, len(raw) - 1} {
				raw[pos] ^= 1
				_, err = VerifyTransaction(v, raw, coins, wu, 8)
				raw[pos] ^= 1
				if k&3 == 2 && (pos == 90 || pos == 109) {
					if err != nil {
						t.Fatalf("NONE bound outputs: %v", err)
					}
				} else if !errors.Is(err, ErrSignature) {
					t.Fatalf("position %d kind %x: %v", pos, k, err)
				}
			}
		}
	}
	raw, coins := signedWire(t, ProposedV3, 1, [2]byte{3, 1})
	if _, err := VerifyTransaction(ProposedV3, raw, coins, maxWeight, 23); err != nil {
		t.Fatal(err)
	}
}

func TestRejectTransaction(t *testing.T) {
	raw, coins := signedWire(t, OriginalV2, 3, [2]byte{1, 1})
	wu := uint64(112*3 + len(raw))
	reject := func(b []byte, weight, units uint64, want error) {
		t.Helper()
		got, err := VerifyTransaction(OriginalV2, b, coins, weight, units)
		if got != (Cost{}) || err == nil || want != nil && !errors.Is(err, want) {
			t.Fatalf("got %+v %v want %v", got, err, want)
		}
	}
	reject(raw, wu-1, 6, ErrWeight)
	reject(raw, wu, 5, ErrBudget)
	if _, err := VerifyTransaction(ProposedV3, raw, coins, wu, 6); !errors.Is(err, ErrEnvelope) {
		t.Fatal(err)
	}
	for _, i := range []int{0, 11, 45, 89, 100, 110, 112, 115, len(raw) - 1} {
		reject(raw[:i], wu, 6, nil)
	}
	reject(append(bytes.Clone(raw), 0), wu+1, 6, ErrWire)
	for _, pos := range []int{4, 5, 6, 43, 89, 98, 110, 111, len(raw) - 5} {
		b := bytes.Clone(raw)
		b[pos] = 0
		if pos == 4 || pos == 43 {
			b[pos] = 1
		}
		reject(b, wu, 6, nil)
	}
	bad := bytes.Clone(raw)
	copy(bad[48:84], bad[7:43])
	reject(bad, wu, 6, ErrCoin)
	bad = bytes.Clone(raw)
	bad[90] = 255
	reject(bad, wu, 6, ErrValue)
	bad = bytes.Clone(raw)
	bad[89] = 1
	reject(append(bad[:100], bad[110:]...), wu, 6, ErrHashType)
	bad = append(bytes.Clone(raw[:6]), 253, 2, 0)
	reject(append(bad, raw[7:]...), wu+8, 6, ErrWire)
	bad = bytes.Clone(raw)
	bad[114] ^= 1
	reject(bad, wu, 5, ErrBudget)
	point := OutPoint(raw[48:84])
	c := coins[point]
	delete(coins, point)
	reject(raw, wu, 6, ErrCoin)
	c.Koinu++
	coins[point] = c
	reject(raw, wu, 6, ErrSignature)
	c.Koinu = maxMoney
	coins[point] = c
	reject(raw, wu, 6, ErrValue)
}

func TestCompactSize(t *testing.T) {
	for _, tc := range []struct {
		b    []byte
		want int
	}{
		{nil, -1}, {[]byte{252}, 252}, {[]byte{253, 253, 0}, 253}, {[]byte{253, 252, 0}, -1},
		{[]byte{254, 255, 255, 0, 0}, -1}, {[]byte{254, 0, 0, 1, 0}, 65536},
		{[]byte{254, 255, 255, 255, 255}, -1}, {[]byte{255}, -1}, {[]byte{254, 1}, -1},
	} {
		c := cursor(tc.b)
		if c.size() != tc.want {
			t.Fatalf("unexpected length: %x", tc.b)
		}
	}
}
