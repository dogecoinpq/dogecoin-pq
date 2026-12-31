package audit

import (
	"bytes"
	"testing"
)

func FuzzClassifyAndExtract(f *testing.F) {
	// P2PKH
	p2pkh := append([]byte{0x76, 0xa9, 0x14}, bytes.Repeat([]byte{0xab}, 20)...)
	p2pkh = append(p2pkh, 0x88, 0xac)
	// P2SH
	p2sh := append([]byte{0xa9, 0x14}, bytes.Repeat([]byte{0xcd}, 20)...)
	p2sh = append(p2sh, 0x87)
	// P2PK compressed
	p2pk := append([]byte{0x21, 0x02}, bytes.Repeat([]byte{0x11}, 32)...)
	p2pk = append(p2pk, 0xac)
	// 1-of-1 bare multisig
	ms := append([]byte{0x51, 0x21, 0x03}, bytes.Repeat([]byte{0x22}, 32)...)
	ms = append(ms, 0x51, 0xae)
	// Valid-shaped P2PKH scriptSig: <71B DER-like sig> <33B compressed pubkey>
	derSig := append([]byte{0x30}, bytes.Repeat([]byte{0x01}, 70)...)
	pub := append([]byte{0x02}, bytes.Repeat([]byte{0x33}, 32)...)
	scriptSig := append([]byte{byte(len(derSig))}, derSig...)
	scriptSig = append(scriptSig, byte(len(pub)))
	scriptSig = append(scriptSig, pub...)

	f.Add(p2pkh, scriptSig)
	f.Add(p2sh, []byte{})
	f.Add(p2pk, []byte{0x4c, 0xff})
	f.Add(ms, []byte{0x4d, 0xff, 0xff})
	f.Add([]byte{0x6a, 0x04, 'D', 'P', 'Q', '1'}, []byte{0x01, 0x02})
	f.Add([]byte{}, []byte{})

	f.Fuzz(func(t *testing.T, scriptPubKey, scriptSig []byte) {
		if len(scriptPubKey) > 4096 || len(scriptSig) > 4096 {
			return
		}
		class, h, hasP2PKH := ClassifyScriptPubKey(scriptPubKey)
		if hasP2PKH != (class == ClassP2PKHUnexposed) {
			t.Fatalf("hasP2PKH=%v inconsistent with class=%q", hasP2PKH, class)
		}
		if (class == ClassOpReturn || class == ClassP2SH || class == ClassP2PKHUnexposed) && class.IsImmediatelyExposed() {
			t.Fatalf("class %q must not be immediately exposed", class)
		}
		// Determinism check.
		class2, h2, has2 := ClassifyScriptPubKey(scriptPubKey)
		if class != class2 || h != h2 || hasP2PKH != has2 {
			t.Fatalf("ClassifyScriptPubKey non-deterministic")
		}

		rev1, ok1 := ExtractRevealedP2PKHHash(scriptSig)
		rev2, ok2 := ExtractRevealedP2PKHHash(scriptSig)
		if ok1 != ok2 || rev1 != rev2 {
			t.Fatalf("ExtractRevealedP2PKHHash non-deterministic")
		}
	})
}

func FuzzParseDOGEAmountToKoinu(f *testing.F) {
	for _, seed := range []string{
		"0",
		"0.00000001",
		"1e-08",
		"10000.00000000",
		"184467440737.09551615",
		"184467440737.09551616",
		"-1",
		"1.000000001",
		"1.000000000000",
		"NaN",
		"Inf",
		"1e309",
		"",
		"1.2.3",
	} {
		f.Add(seed)
	}

	f.Fuzz(func(t *testing.T, raw string) {
		if len(raw) > 256 {
			return
		}
		koinu, err := parseDOGEAmountToKoinu(raw)
		if err != nil {
			return
		}
		formatted := FormatDOGE(koinu)
		roundTrip, err := parseDOGEAmountToKoinu(formatted)
		if err != nil {
			t.Fatalf("FormatDOGE(%d)=%q failed re-parse: %v", koinu, formatted, err)
		}
		if roundTrip != koinu {
			t.Fatalf("round-trip mismatch: raw=%q -> %d -> %q -> %d", raw, koinu, formatted, roundTrip)
		}
	})
}
