package checksigpq

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strings"
	"testing"
)

func fromHex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// Rebuild input zero using the upstream bare transaction skeleton and the
// independently extracted public fixtures. No keys are generated or imported.
func bareSpend(t *testing.T, name, tail string) ([]byte, []Prevout) {
	t.Helper()
	data, err := os.ReadFile("testdata/" + name + ".json")
	if err != nil {
		t.Fatal(err)
	}
	var v map[string]string
	if err := json.Unmarshal(data, &v); err != nil {
		t.Fatal(err)
	}
	var unlock []byte
	for _, run := range [][]byte{fromHex(t, v["signature"]+"01"), fromHex(t, v["public_key"])} {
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
	tx := fromHex(t, "010000000201"+strings.Repeat("00", 35)+"fd")
	tx = append(tx, byte(len(unlock)), byte(len(unlock)>>8))
	tx = append(tx, unlock...)
	tx = append(tx, fromHex(t, "ffffffff02"+strings.Repeat("00", 31)+"0100000000feffffff0200e1f50500000000015100c2eb0b00000000015200000000")...)
	prev := []Prevout{{500000000, fromHex(t, "21"+v["commitment"]+"b8"+tail)}, {700000000, []byte{0x51}}}
	return tx, prev
}

func TestBareInput(t *testing.T) {
	for name, tail := range map[string]string{"ml44": "6d6d6d6d7551", "ml87": "6d6d6d6d6d6d6d7551", "slh128s": "6d6d6d6d6d6d6d6d6d51"} {
		t.Run(name, func(t *testing.T) {
			raw, p := bareSpend(t, name, tail)
			if err := VerifyInput(raw, 0, p); err != nil {
				t.Fatal(err)
			}
			p[1].Koinu++
			if err := VerifyInput(raw, 0, p); !errors.Is(err, ErrSignature) {
				t.Fatalf("wrong amount: %v", err)
			}
			p[1].Koinu--
			for _, b := range [][]byte{nil, raw[:len(raw)-1], append(bytes.Clone(raw), 0), append([]byte{1, 0, 0, 0, 253, 2, 0}, raw[5:]...)} {
				if !errors.Is(VerifyInput(b, 0, p), ErrTransaction) {
					t.Fatal("expected invalid transaction")
				}
			}
			if VerifyInput(raw, -1, p) == nil || VerifyInput(raw, 2, p) == nil || VerifyInput(raw, 0, p[:1]) == nil {
				t.Fatal("expected invalid prevout alignment")
			}
			p[0].ScriptPubKey[34] = 0x61
			if !errors.Is(VerifyInput(raw, 0, p), ErrTemplate) {
				t.Fatal("unexpected opcode accepted")
			}
		})
	}
}

func TestCompactSize(t *testing.T) {
	for _, n := range []int{0, 252, 253, 65535, 65536, maxBytes} {
		r := cursor(encodedScript(make([]byte, n)))
		if r.size() != n || len(r) != n {
			t.Fatalf("size %d", n)
		}
	}
	for _, b := range [][]byte{{253}, {253, 1, 0}, {254, 255, 255, 0, 0}, {254, 255, 255, 255, 255}, {255}} {
		r := cursor(b)
		if r.size() != -1 {
			t.Fatalf("accepted %x", b)
		}
	}
}

// TestPinnedSpends replays the published corpus when the caller supplies it.
// No network or interpreter is used. Pinning also fixes the positional schema.
func TestPinnedSpends(t *testing.T) {
	path := os.Getenv("DOGEPQ_SPENDS_JSON")
	if path == "" {
		t.Skip("set DOGEPQ_SPENDS_JSON to the pinned upstream spends.json")
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if fmt.Sprintf("%x", sha256.Sum256(raw)) != "1765ba0e9d13339141f8f0ae3ab4b146da542407c3aa0db0ee7fc4e0e3a885b0" {
		t.Fatal("unexpected upstream corpus revision")
	}
	parse := func(b []byte, v any) {
		t.Helper()
		if err := json.Unmarshal(b, v); err != nil {
			t.Fatal(err)
		}
	}
	var rows [][]json.RawMessage
	parse(raw, &rows)
	var accepted, rejected, excluded int
	for _, row := range rows {
		if len(row) == 1 {
			continue
		} // corpus heading or section separator
		if len(row) != 5 {
			t.Fatalf("unexpected row length: %d", len(row))
		}
		var label, wire, want string
		parse(row[0], &label)
		if !strings.HasPrefix(label, "ML-DSA-") && !strings.HasPrefix(label, "SLH-DSA-") {
			excluded++
			continue
		}
		var coins [][2]json.RawMessage
		parse(row[2], &coins)
		prev := make([]Prevout, len(coins))
		for i, c := range coins {
			parse(c[0], &prev[i].Koinu)
			var script string
			parse(c[1], &script)
			prev[i].ScriptPubKey = fromHex(t, script)
		}
		parse(row[3], &wire)
		parse(row[4], &want)
		err := VerifyInput(fromHex(t, wire), 0, prev)
		if (err == nil) != (want == "OK") {
			t.Errorf("%s: got %v, expected %s", label, err, want)
		}
		if err == nil {
			accepted++
		} else {
			rejected++
		}
	}
	t.Logf("accepted %d, rejected %d, outside profile %d", accepted, rejected, excluded)
	if accepted != 17 || rejected != 22 || excluded != 11 {
		t.Fatal("unexpected coverage")
	}
}

func TestSingleWithoutOutput(t *testing.T) {
	raw, prev := bareSpend(t, "ml44", "6d6d6d6d7551")
	// Keep one output and select the second input. No SINGLE target exists.
	raw = append(bytes.Clone(raw[:len(raw)-14]), raw[len(raw)-4:]...)
	raw[len(raw)-15] = 1
	tx, err := parseTx(raw, 1, prev)
	if err != nil {
		t.Fatal(err)
	}
	for _, kind := range []byte{3, 0x83, 0, 4, 0xff} {
		if _, err := tx.digest(1, prev, prev[1].ScriptPubKey, kind); !errors.Is(err, ErrTransaction) {
			t.Fatalf("hash type %02x: %v", kind, err)
		}
	}
}

func TestInputBounds(t *testing.T) {
	raw, prev := bareSpend(t, "ml44", "6d6d6d6d7551")
	for i := range raw {
		if _, err := parseTx(raw[:i], 0, prev); err == nil {
			t.Fatalf("accepted truncation at %d", i)
		}
	}
	if VerifyInput(make([]byte, maxBytes+1), 0, prev) == nil {
		t.Fatal("accepted oversized transaction")
	}
	prev[1].Koinu = -1
	if VerifyInput(raw, 0, prev) == nil {
		t.Fatal("accepted negative prevout")
	}
}
