package checksigpq

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"strings"
	"testing"

	"golang.org/x/crypto/ripemd160" //nolint:staticcheck // Required for Dogecoin P2SH HASH160.
)

func seedBareSpend(tb testing.TB, name, tail string) ([]byte, []byte, []byte) {
	tb.Helper()
	data, err := os.ReadFile("testdata/" + name + ".json")
	if err != nil {
		tb.Fatal(err)
	}
	var v map[string]string
	if err := json.Unmarshal(data, &v); err != nil {
		tb.Fatal(err)
	}
	decode := func(s string) []byte {
		b, err := hex.DecodeString(s)
		if err != nil {
			tb.Fatal(err)
		}
		return b
	}
	var unlock []byte
	for _, run := range [][]byte{decode(v["signature"] + "01"), decode(v["public_key"])} {
		for len(run) > 0 {
			n := min(len(run), 520)
			switch {
			case n < 76:
				unlock = append(unlock, byte(n))
			case n < 256:
				unlock = append(unlock, 76, byte(n))
			default:
				unlock = append(unlock, 77, byte(n), byte(n>>8))
			}
			unlock = append(unlock, run[:n]...)
			run = run[n:]
		}
	}
	buildTx := func(scriptSig []byte) []byte {
		tx := decode("010000000201" + strings.Repeat("00", 35) + "fd")
		tx = append(tx, byte(len(scriptSig)), byte(len(scriptSig)>>8))
		tx = append(tx, scriptSig...)
		tx = append(tx, decode("ffffffff02"+strings.Repeat("00", 31)+"0100000000feffffff0200e1f50500000000015100c2eb0b00000000015200000000")...)
		return tx
	}
	redeem := decode("21" + v["commitment"] + "b8" + tail)
	bareTx := buildTx(unlock)

	// Also build a P2SH-wrapped seed with the same unlock + redeem push.
	p2shUnlock := append(bytes.Clone(unlock), byte(len(redeem)))
	p2shUnlock = append(p2shUnlock, redeem...)
	p2shTx := buildTx(p2shUnlock)
	return bareTx, redeem, p2shTx
}

func FuzzVerifyInput(f *testing.F) {
	for name, tail := range map[string]string{
		"ml44":    "6d6d6d6d7551",
		"ml87":    "6d6d6d6d6d6d6d7551",
		"slh128s": "6d6d6d6d6d6d6d6d6d51",
	} {
		bareTx, redeem, p2shTx := seedBareSpend(f, name, tail)
		f.Add(bareTx, redeem, int64(500000000), 0)
		f.Add(bareTx[:len(bareTx)-1], redeem, int64(500000000), 0)

		s := sha256.Sum256(redeem)
		r := ripemd160.New()
		_, _ = r.Write(s[:])
		p2shScript := append([]byte{0xa9, 20}, r.Sum(nil)...)
		p2shScript = append(p2shScript, 0x87)
		f.Add(p2shTx, p2shScript, int64(500000000), 0)
	}
	// Truncated / malicious CompactSize seeds.
	f.Add([]byte{}, []byte{}, int64(0), 0)
	f.Add([]byte{1, 0, 0, 0, 0xfd, 0xff, 0xff}, []byte{0x51}, int64(1), 0)
	f.Add([]byte{1, 0, 0, 0, 0xfe, 0xff, 0xff, 0xff, 0xff}, []byte{0x51}, int64(1), 0)
	f.Add([]byte{1, 0, 0, 0, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff}, []byte{0x51}, int64(1), 0)

	f.Fuzz(func(t *testing.T, wire []byte, scriptPubKey0 []byte, koinu0 int64, index int) {
		if len(wire) > 64*1024 || len(scriptPubKey0) > 2048 {
			return
		}
		prev := []Prevout{
			{Koinu: koinu0, ScriptPubKey: scriptPubKey0},
			{Koinu: 700000000, ScriptPubKey: []byte{0x51}},
		}
		err := VerifyInput(wire, index, prev)
		if err != nil {
			return
		}
		if index < 0 || index >= len(prev) {
			t.Fatalf("VerifyInput accepted out-of-range index %d", index)
		}
		if prev[index].Koinu < 0 {
			t.Fatalf("VerifyInput accepted negative koinu %d", prev[index].Koinu)
		}
		// Must be deterministic.
		if err := VerifyInput(wire, index, prev); err != nil {
			t.Fatalf("VerifyInput non-deterministic: %v", err)
		}
		// Mutating the spent input's own amount must always invalidate the digest
		// (both normal and ANYONECANPAY commit to prev[index].Koinu).
		tampered := []Prevout{prev[0], prev[1]}
		if tampered[index].Koinu == 0 {
			tampered[index].Koinu = 1
		} else {
			tampered[index].Koinu--
		}
		if err := VerifyInput(wire, index, tampered); err == nil {
			t.Fatalf("VerifyInput accepted mutated prev[%d].Koinu", index)
		}
	})
}
