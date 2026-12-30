package checksigpq

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"testing"

	"github.com/cloudflare/circl/sign/mldsa/mldsa44"
	"github.com/cloudflare/circl/sign/mldsa/mldsa87"
	"github.com/cloudflare/circl/sign/slhdsa"
	"golang.org/x/crypto/ripemd160"
)

type draftSigner struct {
	id         draftID
	publicKey  []byte
	commitment []byte
	sign       func(digest [32]byte) ([]byte, error)
}

func newTestDraftSigner(t *testing.T, id draftID) draftSigner {
	t.Helper()
	switch id {
	case ml44:
		pk, sk, err := mldsa44.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatalf("mldsa44.GenerateKey: %v", err)
		}
		pkBytes, err := pk.MarshalBinary()
		if err != nil {
			t.Fatalf("mldsa44.MarshalBinary: %v", err)
		}
		h := sha256.Sum256(pkBytes)
		commit := append([]byte{byte(id)}, h[:]...)
		return draftSigner{
			id:         id,
			publicKey:  pkBytes,
			commitment: commit,
			sign: func(digest [32]byte) ([]byte, error) {
				sig := make([]byte, mldsa44.SignatureSize)
				if err := mldsa44.SignTo(sk, digest[:], []byte(context), false, sig); err != nil {
					return nil, err
				}
				return sig, nil
			},
		}
	case ml87:
		pk, sk, err := mldsa87.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatalf("mldsa87.GenerateKey: %v", err)
		}
		pkBytes, err := pk.MarshalBinary()
		if err != nil {
			t.Fatalf("mldsa87.MarshalBinary: %v", err)
		}
		h := sha256.Sum256(pkBytes)
		commit := append([]byte{byte(id)}, h[:]...)
		return draftSigner{
			id:         id,
			publicKey:  pkBytes,
			commitment: commit,
			sign: func(digest [32]byte) ([]byte, error) {
				sig := make([]byte, mldsa87.SignatureSize)
				if err := mldsa87.SignTo(sk, digest[:], []byte(context), false, sig); err != nil {
					return nil, err
				}
				return sig, nil
			},
		}
	case slh128s:
		pk, sk, err := slhdsa.GenerateKey(rand.Reader, slhdsa.SHA2_128s)
		if err != nil {
			t.Fatalf("slhdsa.GenerateKey: %v", err)
		}
		pkBytes, err := pk.MarshalBinary()
		if err != nil {
			t.Fatalf("slhdsa.MarshalBinary: %v", err)
		}
		h := sha256.Sum256(pkBytes)
		commit := append([]byte{byte(id)}, h[:]...)
		return draftSigner{
			id:         id,
			publicKey:  pkBytes,
			commitment: commit,
			sign: func(digest [32]byte) ([]byte, error) {
				return slhdsa.SignDeterministic(&sk, slhdsa.NewMessage(digest[:]), []byte(context))
			},
		}
	default:
		t.Fatalf("unsupported draft id 0x%02x", byte(id))
		return draftSigner{}
	}
}

func buildCanonicalBareScript(t *testing.T, id draftID, commitment []byte) []byte {
	t.Helper()
	keySize, sigSize, err := sizes(id)
	if err != nil {
		t.Fatalf("sizes(0x%02x): %v", byte(id), err)
	}
	items := 1 + (keySize+519)/520 + (sigSize+1+519)/520
	script := make([]byte, 0, 36+items/2+2)
	script = append(script, 33)
	script = append(script, commitment...)
	script = append(script, 0xb8) // OP_CHECKSIGPQ (upstream draft NOP9)
	script = append(script, bytes.Repeat([]byte{0x6d}, items/2)...)
	if items%2 == 1 {
		script = append(script, 0x75)
	}
	script = append(script, 0x51)
	return script
}

func buildP2SHScriptPubKey(redeem []byte) []byte {
	sum := sha256.Sum256(redeem)
	h := ripemd160.New()
	h.Write(sum[:])
	out := make([]byte, 0, 23)
	out = append(out, 0xa9, 20)
	out = append(out, h.Sum(nil)...)
	out = append(out, 0x87)
	return out
}

func appendMinimalPushes(dst, data []byte) []byte {
	for len(data) > 0 {
		n := min(len(data), 520)
		switch {
		case n <= 75:
			dst = append(dst, byte(n))
		case n <= 255:
			dst = append(dst, 0x4c, byte(n))
		default:
			dst = le.AppendUint16(append(dst, 0x4d), uint16(n))
		}
		dst = append(dst, data[:n]...)
		data = data[n:]
	}
	return dst
}

type rawInputSpec struct {
	point    [36]byte
	script   []byte
	sequence uint32
}

type rawOutputSpec struct {
	koinu  int64
	script []byte
}

func serializeLegacyTx(version uint32, inputs []rawInputSpec, outputs []rawOutputSpec, locktime uint32) []byte {
	var buf bytes.Buffer
	_ = binary.Write(&buf, binary.LittleEndian, version)
	writeVarInt(&buf, len(inputs))
	for _, in := range inputs {
		buf.Write(in.point[:])
		buf.Write(encodedScript(in.script))
		_ = binary.Write(&buf, binary.LittleEndian, in.sequence)
	}
	writeVarInt(&buf, len(outputs))
	for _, out := range outputs {
		_ = binary.Write(&buf, binary.LittleEndian, out.koinu)
		buf.Write(encodedScript(out.script))
	}
	_ = binary.Write(&buf, binary.LittleEndian, locktime)
	return buf.Bytes()
}

func writeVarInt(buf *bytes.Buffer, n int) {
	switch {
	case n < 253:
		buf.WriteByte(byte(n))
	case n <= 65535:
		buf.WriteByte(253)
		_ = binary.Write(buf, binary.LittleEndian, uint16(n))
	default:
		buf.WriteByte(254)
		_ = binary.Write(buf, binary.LittleEndian, uint32(n))
	}
}

func TestMultiInputSharedCacheBareP2SHAndAllSigHashModes(t *testing.T) {
	sML44A := newTestDraftSigner(t, ml44)
	sML87 := newTestDraftSigner(t, ml87)
	sSLH := newTestDraftSigner(t, slh128s)
	sML44B := newTestDraftSigner(t, ml44)

	code0 := buildCanonicalBareScript(t, ml44, sML44A.commitment)
	redeem1 := buildCanonicalBareScript(t, ml87, sML87.commitment)
	spk1 := buildP2SHScriptPubKey(redeem1)
	code2 := buildCanonicalBareScript(t, slh128s, sSLH.commitment)
	redeem3 := buildCanonicalBareScript(t, ml44, sML44B.commitment)
	spk3 := buildP2SHScriptPubKey(redeem3)
	legacySPK := []byte{0x51}

	prev := []Prevout{
		{Koinu: 100_000_000, ScriptPubKey: code0},
		{Koinu: 200_000_000, ScriptPubKey: spk1},
		{Koinu: 300_000_000, ScriptPubKey: code2},
		{Koinu: 400_000_000, ScriptPubKey: spk3},
		{Koinu: 500_000_000, ScriptPubKey: legacySPK},
	}

	inputs := make([]rawInputSpec, len(prev))
	for i := range inputs {
		inputs[i].point[0] = byte(i + 1)
		inputs[i].point[32] = byte(i) // vout
		inputs[i].sequence = 0xffffffff - uint32(i)
	}
	inputs[4].script = []byte{0x51} // non-PQ legacy input

	outputs := []rawOutputSpec{
		{koinu: 350_000_000, script: []byte{0x51}},
		{koinu: 450_000_000, script: []byte{0x52}},
		{koinu: 699_000_000, script: []byte{0x53}},
	}

	// Build unsigned skeleton first so ParseTransaction computes exact digests
	// (DogecoinPQSighash commits to outpoints/amounts/scriptPubKeys/sequences/outputs,
	// never input scriptSigs).
	unsignedRaw := serializeLegacyTx(2, inputs, outputs, 123456)
	parsedSkeleton, err := ParseTransaction(unsignedRaw, prev)
	if err != nil {
		t.Fatalf("ParseTransaction(skeleton): %v", err)
	}
	if parsedSkeleton.InputCount() != 5 || parsedSkeleton.OutputCount() != 3 {
		t.Fatalf("counts = (%d,%d), want (5,3)", parsedSkeleton.InputCount(), parsedSkeleton.OutputCount())
	}

	signConfigs := []struct {
		idx    int
		signer draftSigner
		code   []byte
		p2sh   bool
		kind   byte
	}{
		{idx: 0, signer: sML44A, code: code0, p2sh: false, kind: 0x01},  // ALL
		{idx: 1, signer: sML87, code: redeem1, p2sh: true, kind: 0x03},  // SINGLE (binds output 1)
		{idx: 2, signer: sSLH, code: code2, p2sh: false, kind: 0x81},    // ALL|ANYONECANPAY
		{idx: 3, signer: sML44B, code: redeem3, p2sh: true, kind: 0x82}, // NONE|ANYONECANPAY
	}

	for _, sc := range signConfigs {
		digest, err := parsedSkeleton.digest(sc.idx, sc.code, sc.kind)
		if err != nil {
			t.Fatalf("digest(input %d, kind 0x%02x): %v", sc.idx, sc.kind, err)
		}
		sig, err := sc.signer.sign(digest)
		if err != nil {
			t.Fatalf("sign(input %d): %v", sc.idx, err)
		}
		var unlock []byte
		unlock = appendMinimalPushes(unlock, append(sig, sc.kind))
		unlock = appendMinimalPushes(unlock, sc.signer.publicKey)
		if sc.p2sh {
			unlock = append(unlock, byte(len(sc.code)))
			unlock = append(unlock, sc.code...)
		}
		inputs[sc.idx].script = unlock
	}

	raw := serializeLegacyTx(2, inputs, outputs, 123456)

	// 1. Shared O(N) cache VerifyInputs MUST verify all 4 PQ inputs cleanly while skipping legacy input 4.
	if err := VerifyInputs(raw, prev, []int{0, 1, 2, 3}); err != nil {
		t.Fatalf("VerifyInputs([0,1,2,3]): %v", err)
	}

	// 2. Parity check: ParsedTx.VerifyInput(i) matches uncached VerifyInput(raw, i, prev) for all inputs.
	parsed, err := ParseTransaction(raw, prev)
	if err != nil {
		t.Fatalf("ParseTransaction(signed): %v", err)
	}
	for _, idx := range []int{0, 1, 2, 3} {
		if err := parsed.VerifyInput(idx); err != nil {
			t.Fatalf("parsed.VerifyInput(%d): %v", idx, err)
		}
		if err := VerifyInput(raw, idx, prev); err != nil {
			t.Fatalf("VerifyInput(%d): %v", idx, err)
		}
	}

	// 3. Defensive snapshot isolation: mutating caller raw & prev buffers MUST NOT
	// invalidate an already-parsed ParsedTx.
	rawCopy := bytes.Clone(raw)
	prevCopy := make([]Prevout, len(prev))
	for i, p := range prev {
		prevCopy[i] = Prevout{Koinu: p.Koinu, ScriptPubKey: bytes.Clone(p.ScriptPubKey)}
	}
	isolated, err := ParseTransaction(rawCopy, prevCopy)
	if err != nil {
		t.Fatalf("ParseTransaction(copy): %v", err)
	}
	for i := range rawCopy {
		rawCopy[i] ^= 0xff
	}
	for i := range prevCopy {
		prevCopy[i].Koinu = 0
		for j := range prevCopy[i].ScriptPubKey {
			prevCopy[i].ScriptPubKey[j] ^= 0xff
		}
	}
	if err := isolated.VerifyInputs([]int{0, 1, 2, 3}); err != nil {
		t.Fatalf("caller buffer mutation poisoned ParsedTx: %v", err)
	}

	// 4. SIGHASH semantics cross-check: mutating output 1 breaks input 0 (ALL),
	// input 1 (SINGLE on out 1), and input 2 (ALL|ANYONECANPAY), while input 3
	// (NONE|ANYONECANPAY) STILL succeeds.
	outputsMod := append([]rawOutputSpec(nil), outputs...)
	outputsMod[1].koinu++
	rawOutMod := serializeLegacyTx(2, inputs, outputsMod, 123456)
	parsedOutMod, err := ParseTransaction(rawOutMod, prev)
	if err != nil {
		t.Fatalf("ParseTransaction(outMod): %v", err)
	}
	for _, idx := range []int{0, 1, 2} {
		if err := parsedOutMod.VerifyInput(idx); !errors.Is(err, ErrSignature) {
			t.Fatalf("output-1 tamper input %d err = %v, want ErrSignature", idx, err)
		}
	}
	if err := parsedOutMod.VerifyInput(3); err != nil {
		t.Fatalf("NONE|ANYONECANPAY input 3 should ignore output mutation: %v", err)
	}

	// 5. ANYONECANPAY semantics cross-check: mutating legacy input 4's prevout amount
	// breaks inputs 0 & 1 (non-ANYONECANPAY), while inputs 2 & 3 (ANYONECANPAY) STILL succeed.
	prevAmtMod := make([]Prevout, len(prev))
	copy(prevAmtMod, prev)
	prevAmtMod[4].Koinu++
	parsedAmtMod, err := ParseTransaction(raw, prevAmtMod)
	if err != nil {
		t.Fatalf("ParseTransaction(amtMod): %v", err)
	}
	for _, idx := range []int{0, 1} {
		if err := parsedAmtMod.VerifyInput(idx); !errors.Is(err, ErrSignature) {
			t.Fatalf("input-4 amount tamper input %d err = %v, want ErrSignature", idx, err)
		}
	}
	for _, idx := range []int{2, 3} {
		if err := parsedAmtMod.VerifyInput(idx); err != nil {
			t.Fatalf("ANYONECANPAY input %d should ignore input-4 amount change: %v", idx, err)
		}
	}

	// 6. Negative: single-byte tamper in input 2 signature fails VerifyInputs.
	inputsBadSig := make([]rawInputSpec, len(inputs))
	copy(inputsBadSig, inputs)
	inputsBadSig[2].script = bytes.Clone(inputs[2].script)
	inputsBadSig[2].script[10] ^= 0x80
	rawBadSig := serializeLegacyTx(2, inputsBadSig, outputs, 123456)
	if err := VerifyInputs(rawBadSig, prev, []int{0, 1, 2, 3}); !errors.Is(err, ErrSignature) {
		t.Fatalf("tampered input-2 sig err = %v, want ErrSignature", err)
	}

	// 7. Negative: P2SH redeem-script hash mismatch fails with ErrTemplate.
	prevBadP2SH := make([]Prevout, len(prev))
	copy(prevBadP2SH, prev)
	prevBadP2SH[1].ScriptPubKey = bytes.Clone(prev[1].ScriptPubKey)
	prevBadP2SH[1].ScriptPubKey[5] ^= 0x01
	if err := VerifyInput(raw, 1, prevBadP2SH); !errors.Is(err, ErrTemplate) {
		t.Fatalf("P2SH hash mismatch err = %v, want ErrTemplate", err)
	}

	// 8. Negative: VerifyInputs rejects empty, duplicate, out-of-range, and legacy template inputs.
	for _, badIndices := range [][]int{nil, {}, {0, 0}, {-1}, {5}, {0, 2, 2}} {
		if err := parsed.VerifyInputs(badIndices); !errors.Is(err, ErrTransaction) {
			t.Fatalf("VerifyInputs(%v) err = %v, want ErrTransaction", badIndices, err)
		}
	}
	if err := parsed.VerifyInput(4); !errors.Is(err, ErrTemplate) {
		t.Fatalf("legacy non-PQ input 4 err = %v, want ErrTemplate", err)
	}

	// 9. Negative: nil ParsedTx receiver safety.
	var nilTx *ParsedTx
	if nilTx.InputCount() != 0 || nilTx.OutputCount() != 0 {
		t.Fatal("nil ParsedTx counts should be 0")
	}
	if err := nilTx.VerifyInput(0); !errors.Is(err, ErrTransaction) {
		t.Fatalf("nilTx.VerifyInput err = %v, want ErrTransaction", err)
	}
	if err := nilTx.VerifyInputs([]int{0}); !errors.Is(err, ErrTransaction) {
		t.Fatalf("nilTx.VerifyInputs err = %v, want ErrTransaction", err)
	}
}

func BenchmarkDigestMultiInputCache(b *testing.B) {
	const numInputs = 32
	inputs := make([]rawInputSpec, numInputs)
	prev := make([]Prevout, numInputs)
	code := bytes.Repeat([]byte{0x51}, 41)
	for i := 0; i < numInputs; i++ {
		var pt [36]byte
		pt[0] = byte(i + 1)
		inputs[i] = rawInputSpec{point: pt, script: []byte{0x51}, sequence: 0xffffffff}
		prev[i] = Prevout{Koinu: int64(100_000_000 + i), ScriptPubKey: code}
	}
	outputs := []rawOutputSpec{
		{koinu: 2_000_000_000, script: []byte{0x51}},
		{koinu: 1_000_000_000, script: []byte{0x52}},
	}
	raw := serializeLegacyTx(2, inputs, outputs, 0)

	b.Run("Cached_32Inputs", func(b *testing.B) {
		b.ReportAllocs()
		for i := 0; i < b.N; i++ {
			parsed, err := ParseTransaction(raw, prev)
			if err != nil {
				b.Fatal(err)
			}
			for idx := 0; idx < numInputs; idx++ {
				if _, err := parsed.digest(idx, code, 0x01); err != nil {
					b.Fatal(err)
				}
			}
		}
	})

	b.Run("ReparsedPerInput_32Inputs", func(b *testing.B) {
		b.ReportAllocs()
		for i := 0; i < b.N; i++ {
			for idx := 0; idx < numInputs; idx++ {
				parsed, err := parseTx(raw, idx, prev)
				if err != nil {
					b.Fatal(err)
				}
				if _, err := parsed.digest(idx, code, 0x01); err != nil {
					b.Fatal(err)
				}
			}
		}
	})
}
