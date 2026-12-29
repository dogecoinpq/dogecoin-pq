// Run as a named test file from the pinned DogeGo module. This test imports
// its real wire package. Only the adapter below supplies the draft digest.
package interop

import (
	"bytes"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"dogego/consensus"
	"dogego/wire"
)

type vector struct {
	Legacy struct {
		Script string   `json:"script_hex"`
		Hashes []string `json:"sighash_all"`
	} `json:"legacy_control"`
	Version     int    `json:"program_version"`
	Raw         string `json:"wire_hex"`
	Base        string `json:"stripped_hex"`
	TxID, WTxID string
	Size        int `json:"bytes"`
	Weight      int
	VSize       int    `json:"vbytes"`
	Fee         int64  `json:"fee_koinu"`
	Prev        []coin `json:"prevouts"`
}
type coin struct {
	Point   string `json:"outpoint_wire"`
	Amount  int64  `json:"koinu"`
	Program string `json:"script_hex"`
	Digest  string `json:"sighash"`
}

func load(t testing.TB, name string, dst any) {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(os.Getenv("DIP360_VECTORS"), name))
	if err != nil {
		t.Fatal(err)
	}
	if err = json.Unmarshal(b, dst); err != nil {
		t.Fatal(err)
	}
}

func decode(t testing.TB, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func match(t testing.TB, d [32]byte, want string, display bool) {
	t.Helper()
	if display {
		slices.Reverse(d[:])
	}
	var h [32]byte
	if len(want) != 64 {
		t.Fatal("digest size")
	}
	if _, err := hex.Decode(h[:], []byte(want)); err != nil || subtle.ConstantTimeCompare(d[:], h[:]) != 1 {
		t.Fatal("digest mismatch")
	}
}

// ReadTx consumes one transaction from a stream. Exact framing and
// canonical re-encoding are checks by this caller, not DogeGo policy.
func roundTrip(b []byte) (*wire.Tx, error) {
	r := bytes.NewReader(b)
	tx, err := wire.ReadTx(r)
	if err != nil {
		return nil, err
	}
	enc, err := tx.Serialize()
	if err != nil {
		return nil, err
	}
	if r.Len() != 0 || !bytes.Equal(enc, b) {
		return nil, errors.New("noncanonical or trailing data")
	}
	return tx, nil
}

func point(in *wire.TxIn) []byte {
	return binary.LittleEndian.AppendUint32(bytes.Clone(in.PrevHash[:]), in.PrevIdx)
}

// These two fixed cases have only short scripts, so a one-byte CompactSize
// is sufficient. This is not a general purpose sighash API.
func script(b []byte) []byte {
	if len(b) >= 253 {
		panic("unexpected fixture script")
	}
	return append([]byte{byte(len(b))}, b...)
}

func fixtureDigest(tx *wire.Tx, prev []wire.TxOut, i int, kind byte) [32]byte {
	le := binary.LittleEndian
	var points, amounts, programs, sequences, outputs bytes.Buffer
	for j := range tx.Vin {
		points.Write(point(&tx.Vin[j]))
		amounts.Write(le.AppendUint64(nil, uint64(prev[j].Value)))
		programs.Write(script(prev[j].PkScript))
		sequences.Write(le.AppendUint32(nil, tx.Vin[j].Sequence))
	}
	encode := func(o wire.TxOut) []byte { return append(le.AppendUint64(nil, uint64(o.Value)), script(o.PkScript)...) }
	for _, out := range tx.Vout {
		outputs.Write(encode(out))
	}
	tag := sha256.Sum256([]byte("DogecoinPQSighash"))
	var msg bytes.Buffer
	hash := func(b []byte) { h := sha256.Sum256(b); msg.Write(h[:]) }
	msg.Write(tag[:])
	msg.Write(tag[:])
	msg.Write([]byte{0, kind})
	msg.Write(le.AppendUint32(nil, uint32(tx.Version)))
	msg.Write(le.AppendUint32(nil, tx.LockTime))
	if kind&0x80 == 0 {
		hash(points.Bytes())
		hash(amounts.Bytes())
		hash(programs.Bytes())
		hash(sequences.Bytes())
	}
	if kind&3 == 1 {
		hash(outputs.Bytes())
	}
	msg.WriteByte(0)
	if kind&0x80 != 0 {
		msg.Write(point(&tx.Vin[i]))
		msg.Write(encode(prev[i]))
		msg.Write(le.AppendUint32(nil, tx.Vin[i].Sequence))
	} else {
		msg.Write(le.AppendUint32(nil, uint32(i)))
	}
	if kind&3 == 3 {
		hash(encode(tx.Vout[i]))
	}
	hash(script(prev[i].PkScript))
	return sha256.Sum256(msg.Bytes())
}

func TestDogeGoInterop(t *testing.T) {
	var v vector
	load(t, "dip360_interop.json", &v)
	raw := decode(t, v.Raw)
	tx, err := roundTrip(raw)
	if err != nil || len(raw) < 115 || v.Version != 3 || len(v.Prev) != 2 || len(tx.Vin) != 2 || len(tx.Vout) != 2 || !tx.HasWitness() {
		t.Fatal("wire", err)
	}
	if !bytes.Equal(tx.SerializeForHash(), decode(t, v.Base)) {
		t.Fatal("stripped bytes")
	}
	match(t, tx.TxHash(), v.TxID, true)
	match(t, tx.WTxHash(), v.WTxID, true)
	size, e1 := wire.TransactionTotalSize(tx)
	weight, e2 := wire.TransactionWeight(tx)
	vsize, e3 := wire.TransactionVirtualSize(tx)
	if e1 != nil || e2 != nil || e3 != nil || size != v.Size || weight != v.Weight || vsize != v.VSize {
		t.Fatal("size")
	}
	prev := make([]wire.TxOut, 2)
	var fee int64
	for i, p := range v.Prev {
		in := &tx.Vin[i]
		if !bytes.Equal(point(in), decode(t, p.Point)) || len(in.Witness) != 3 || len(in.Witness[0]) == 0 || !bytes.Equal(in.Witness[2], []byte{byte(i + 1)}) {
			t.Fatal("input")
		}
		prev[i] = wire.TxOut{Value: p.Amount, PkScript: decode(t, p.Program)}
		fee += p.Amount
	}
	for _, out := range tx.Vout {
		fee -= out.Value
	}
	if fee != v.Fee {
		t.Fatal("fee")
	}
	for i, in := range tx.Vin {
		sig := in.Witness[0]
		if sig[len(sig)-1] != 1 {
			t.Fatal("scope")
		}
		match(t, fixtureDigest(tx, prev, i, 1), v.Prev[i].Digest, false)
	}
	if _, err := wire.CalcSignatureHashLegacy(prev[0].PkScript, wire.SigHashAll, tx, 0); err == nil {
		t.Fatal("expected witness refusal by legacy API")
	}
	base, err := roundTrip(decode(t, v.Base))
	if err != nil || base.HasWitness() || len(base.Vin) != 2 || len(base.Vout) != 2 {
		t.Fatal("base transaction", err)
	}
	if err := consensus.CheckTransaction(tx, true); err == nil || err.Error() != "bad-txns-witness-not-supported" {
		t.Fatal("review changed DogeGo witness behavior", err)
	}
	if err := consensus.CheckTransaction(base, true); err != nil {
		t.Fatal("stripped control", err)
	}
	if len(v.Legacy.Hashes) != 2 {
		t.Fatal("legacy controls")
	}
	for i, h := range v.Legacy.Hashes {
		d, err := wire.CalcSignatureHashLegacy(decode(t, v.Legacy.Script), wire.SigHashAll, base, i)
		if err != nil {
			t.Fatal("legacy digest", err)
		}
		match(t, d, h, false)
	}
	var golden struct{ Hashes []string }
	load(t, "dip360_digest.json", &golden)
	if len(golden.Hashes) != 24 {
		t.Fatal("digest count")
	}
	k := 0
	for _, version := range []byte{2, 3} {
		for i := range prev {
			prev[i].PkScript = append([]byte{0x50 + version, 32}, bytes.Repeat([]byte{0x61 + byte(i)}, 32)...)
		}
		for i := range prev {
			for _, mode := range []byte{1, 2, 3, 129, 130, 131} {
				match(t, fixtureDigest(base, prev, i, mode), golden.Hashes[k], false)
				k++
			}
		}
	}
	badFlag := bytes.Clone(raw)
	badFlag[5] = 3
	for _, bad := range [][]byte{raw[:len(raw)-1], badFlag, append(bytes.Clone(raw), 0)} {
		if _, err := roundTrip(bad); err == nil {
			t.Fatal("bad framing accepted")
		}
	}
	// A syntactically valid witness mutation still parses. It changes only
	// wtxid. This layer does not verify a PQ signature.
	changed := bytes.Clone(raw)
	changed[114] ^= 1
	altered, err := roundTrip(changed)
	if err != nil {
		t.Fatal(err)
	}
	match(t, altered.TxHash(), v.TxID, true)
	a, b := altered.WTxHash(), tx.WTxHash()
	if subtle.ConstantTimeCompare(a[:], b[:]) == 1 {
		t.Fatal("witness mutation lost")
	}
	t.Logf("DogeGo wire: IDs, %d bytes, %d WU, %d vB, fee from supplied prevouts %d koinu; 2 legacy controls; CheckTransaction: bad-txns-witness-not-supported; adapter: 24+2 digests; no native PQ verification", size, weight, vsize, fee)
}

func BenchmarkDogeGoRoundTrip(b *testing.B) {
	var v vector
	load(b, "dip360_interop.json", &v)
	raw := decode(b, v.Raw)
	b.ReportAllocs()
	b.SetBytes(int64(len(raw)))
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := roundTrip(raw); err != nil {
			b.Fatal(err)
		}
	}
}
