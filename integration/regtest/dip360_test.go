package regtest

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"os"
	"slices"
	"testing"

	"github.com/cloudflare/circl/sign"
	"github.com/cloudflare/circl/sign/mldsa/mldsa44"
	"github.com/cloudflare/circl/sign/mldsa/mldsa87"
	"github.com/cloudflare/circl/sign/slhdsa"
	"github.com/dogecoinpq/dogecoin-pq/pkg/dip360"
	"golang.org/x/crypto/scrypt"
)

type nativeCoin struct {
	id         byte
	pk, script []byte
	sk         sign.PrivateKey
	point      dip360.OutPoint
}

type nativeTx struct {
	wire, stripped []byte
	sigStart       int
}

func nativeFunding(t *testing.T, miner *node, version byte) ([]string, []nativeCoin) {
	// Eight ML-DSA-44 plus one ML-DSA-87 cost 29. One of each scheme costs 28.
	return fundNativeSchemes(t, miner, version, []byte{1, 2, 3, 1, 1, 1, 1, 1, 1, 1})
}

func fundNativeSchemes(t *testing.T, miner *node, version byte, ids []byte) ([]string, []nativeCoin) {
	return fundNativeValue(t, miner, version, ids, 10*testCoin)
}

func fundNativeValue(t *testing.T, miner *node, version byte, ids []byte, amount uint64) ([]string, []nativeCoin) {
	var src string
	miner.must(t, "getnewaddress", &src)
	var history []string
	miner.must(t, "generatetoaddress", &history, 1, src, 1000000, 0)
	var block struct{ Tx []string }
	miner.must(t, "getblock", &block, history[0], 1)
	history = append(history, mineBlocks(t, miner, 18, 0)...)
	history = append(history, mineBlocks(t, miner, 42, 1)...)
	schemes := []sign.Scheme{nil, mldsa44.Scheme(), mldsa87.Scheme(), slhdsa.SHA2_128s.Scheme()}
	coins := make([]nativeCoin, len(ids))
	le := binary.LittleEndian
	id := wireID(t, block.Tx[0])
	raw := append(le.AppendUint32(nil, 2), 1)
	raw = le.AppendUint32(append(raw, id[:]...), 0)
	raw = append(le.AppendUint32(append(raw, 0), 0xffffffff), byte(len(ids)+1))
	for i, id := range ids {
		pk, sk, err := schemes[id].GenerateKey()
		if err != nil {
			t.Fatal(err)
		}
		pub, err := pk.MarshalBinary()
		if err != nil {
			t.Fatal(err)
		}
		hash := sha256.Sum256(append([]byte{id}, pub...))
		script := append([]byte{0x50 + version, 32}, hash[:]...)
		coins[i] = nativeCoin{id: id, pk: pub, script: script, sk: sk}
		raw = append(le.AppendUint64(raw, amount), 34)
		raw = append(raw, script...)
	}
	raw = append(le.AppendUint64(raw, uint64(fixtureAmount-int64(len(ids))*int64(amount)-testCoin)), 25)
	raw = le.AppendUint32(append(raw, ownedScript(t, miner, src)...), 0)
	var parent string
	miner.must(t, "sendrawtransaction", &parent, signLegacy(t, miner, hex.EncodeToString(raw)))
	history = append(history, mineBlocks(t, miner, 1, 1)...)
	txid := wireID(t, parent)
	for i := range coins {
		copy(coins[i].point[:], txid[:])
		le.PutUint32(coins[i].point[32:], uint32(i))
	}
	return history, coins
}

// Sign the external proposal format independently of the verifier. Each input
// spends ten coins and returns nine to its own program in the same position.
func nativeSpend(t *testing.T, coins []nativeCoin, kinds ...byte) nativeTx {
	return nativeSpendValue(t, coins, 10*testCoin, kinds...)
}

func nativeSpendValue(t *testing.T, coins []nativeCoin, value uint64, kinds ...byte) nativeTx {
	t.Helper()
	le := binary.LittleEndian
	view := make(map[dip360.OutPoint]dip360.Coin)
	version := le.AppendUint32(nil, 2)
	lock := make([]byte, 4)
	sequence := le.AppendUint32(nil, 0xffffffff)
	amount := le.AppendUint64(nil, value)
	body := []byte{byte(len(coins))}
	var points, amounts, scripts, seqs, outs []byte
	for _, c := range coins {
		view[c.point] = dip360.Coin{Koinu: value, ScriptPubKey: c.script}
		body = append(body, c.point[:]...)
		body = append(append(body, 0), sequence...)
		points = append(points, c.point[:]...)
		amounts = append(amounts, amount...)
		scripts = append(append(scripts, 34), c.script...)
		seqs = append(seqs, sequence...)
		outs = append(append(le.AppendUint64(outs, value-testCoin), 34), c.script...)
	}
	body = append(append(body, byte(len(coins))), outs...)
	tx := nativeTx{stripped: bytes.Join([][]byte{version, body, lock}, nil)}
	b := bytes.Join([][]byte{version, {0, 1}, body}, nil)
	tx.sigStart = len(b) + 4 // stack count and CompactSize of the first signature
	tag := sha256.Sum256([]byte("DogecoinPQSighash"))
	for i, c := range coins {
		kind := kinds[i]
		h := sha256.New()
		writeHash := func(data []byte) { v := sha256.Sum256(data); h.Write(v[:]) }
		h.Write(tag[:])
		h.Write(tag[:])
		h.Write([]byte{0, kind})
		h.Write(version)
		h.Write(lock)
		if kind&128 == 0 {
			writeHash(points)
			writeHash(amounts)
			writeHash(scripts)
			writeHash(seqs)
		}
		if kind&3 == 1 {
			writeHash(outs)
		}
		h.Write([]byte{0})
		script := append([]byte{34}, c.script...)
		if kind&128 != 0 {
			h.Write(c.point[:])
			h.Write(amount)
			h.Write(script)
			h.Write(sequence)
		} else {
			h.Write(le.AppendUint32(nil, uint32(i)))
		}
		if kind&3 == 3 {
			writeHash(outs[43*i : 43*(i+1)])
		}
		writeHash(script)
		sig := c.sk.Scheme().Sign(c.sk, h.Sum(nil), nil)
		b = append(b, 3)
		for _, v := range [][]byte{append(sig, kind), c.pk, {c.id}} {
			if len(v) < 253 {
				b = append(b, byte(len(v)))
			} else {
				b = le.AppendUint16(append(b, 253), uint16(len(v)))
			}
			b = append(b, v...)
		}
	}
	tx.wire = append(b, lock...)
	v := dip360.Version(coins[0].script[0] - 0x50)
	if _, err := dip360.VerifyTransaction(v, tx.wire, view, 4_000_000, 31); err != nil {
		t.Fatal(err)
	}
	return tx
}

func nativeRoot(level [][32]byte) [32]byte {
	for len(level) > 1 {
		var next [][32]byte
		for i := 0; i < len(level); i += 2 {
			right := level[min(i+1, len(level)-1)]
			next = append(next, hash256(append(level[i][:], right[:]...)))
		}
		level = next
	}
	return level[0]
}

// Build height 63 independently of Core's package selector so a validator
// sees well-formed blocks even when their aggregate cost exceeds its budget.
func nativeBlock(t *testing.T, parent []byte, txs []nativeTx) []byte {
	return nativeFixtureBlock(t, parent, txs, 63, nil)
}

// Heights 63 and 64 need a one-byte script number. A zero-value
// coinbase marker counts as script history but never as a wallet input.
func nativeFixtureBlock(t *testing.T, parent []byte, txs []nativeTx, height byte, marker []byte) []byte {
	if (height != 63 && height != 64) || (marker != nil && len(marker) != 34) {
		t.Fatal("unsupported block fixture")
	}
	le := binary.LittleEndian
	ids := make([][32]byte, len(txs)+1)
	wids := make([][32]byte, len(ids))
	for i, tx := range txs {
		ids[i+1] = hash256(tx.stripped)
		wids[i+1] = hash256(tx.wire)
	}
	root := nativeRoot(wids)
	zero := make([]byte, 32)
	commitment := hash256(append(root[:], zero...))
	version := le.AppendUint32(nil, 1)
	null := le.AppendUint32(append([]byte{1}, zero...), 0xffffffff)
	cb := le.AppendUint32(append(bytes.Clone(null), 2, 1, height), 0xffffffff)
	if marker != nil {
		cb = le.AppendUint64(append(cb, 2), 0)
		cb = append(append(cb, byte(len(marker))), marker...)
	} else {
		cb = append(cb, 1)
	}
	cb = le.AppendUint64(cb, 0)
	cb = append(cb, 38, 0x6a, 36, 0xaa, 0x21, 0xa9, 0xed)
	cb = append(cb, commitment[:]...)
	lock := make([]byte, 4)
	ids[0] = hash256(bytes.Join([][]byte{version, cb, lock}, nil))
	coinbase := bytes.Join([][]byte{version, {0, 1}, cb, {1, 32}, zero, lock}, nil)
	header := bytes.Clone(parent[:80])
	previous := hash256(header)
	copy(header[4:], previous[:])
	merkle := nativeRoot(ids)
	copy(header[36:], merkle[:])
	le.PutUint32(header[68:], le.Uint32(header[68:])+1)
	// Same minimal parent chain construction as CAuxPow::initAuxPow.
	digest := hash256(header)
	slices.Reverse(digest[:])
	aux := bytes.Join([][]byte{version, null, {41, 40}, digest[:], {1}, make([]byte, 7), {255, 255, 255, 255, 0}, lock}, nil)
	auxRoot := hash256(aux)
	ph := make([]byte, 80)
	ph[0] = 1
	copy(ph[36:], auxRoot[:])
	if le.Uint32(header[72:]) != 0x207fffff {
		t.Fatal("unexpected Regtest target")
	}
	for nonce := uint32(0); ; nonce++ {
		if nonce >= 1000 {
			t.Fatal("Regtest parent mining exhausted")
		}
		le.PutUint32(ph[76:], nonce)
		pow, err := scrypt.Key(ph, ph, 1024, 1, 1, 32)
		if err != nil {
			t.Fatal(err)
		}
		if pow[31] < 0x7f {
			break
		}
	}
	block := bytes.Join([][]byte{header, aux, make([]byte, 42), ph, {byte(len(ids))}, coinbase}, nil)
	for _, tx := range txs {
		block = append(block, tx.wire...)
	}
	return block
}

func TestDIP360NativeBlock(t *testing.T) {
	bin := os.Getenv("DOGECOIND_PQ")
	if bin == "" {
		t.Skip("requires the C++ PQ overlay")
	}
	miner := startNode(t, bin, options{wallet: true, pq: true, dipVersion: 3})
	history, coins := nativeFunding(t, miner, 3)
	validator := startNode(t, bin, options{pq: true, dipVersion: 3})
	wrong := startNode(t, bin, options{pq: true, dipVersion: 2})
	for _, n := range []*node{validator, wrong} {
		transfer(t, miner, n, history)
	}
	tip := history[len(history)-1]
	var raw string
	miner.must(t, "getblock", &raw, tip, 0)
	parent, err := hex.DecodeString(raw)
	if err != nil {
		t.Fatal(err)
	}
	exact := nativeSpend(t, coins[:3], 1, 0x82, 0x83)
	disabled := startNode(t, bin, options{pq: true})
	rejectSpend(t, disabled, exact.wire, "no-witness-yet")
	rejectSpend(t, wrong, exact.wire, "bad-dip360-envelope")
	rejectSpend(t, miner, exact.stripped, "bad-dip360-envelope")
	// Valid under a larger Go budget, too costly even as a single transaction here.
	rejectSpend(t, miner, nativeSpend(t, coins[:4], 1, 2, 3, 129).wire, "bad-dip360-format-or-budget")
	bad := exact
	bad.wire = bytes.Clone(exact.wire)
	bad.wire[bad.sigStart] ^= 1
	rejectSpend(t, miner, bad.wire, "bad-dip360-signature")
	change := bytes.Clone(exact.wire)
	change[len(change)-7] ^= 1
	rejectSpend(t, miner, change, "bad-dip360-commitment")
	change = bytes.Clone(exact.wire)
	change[len(change)-5] = 0xff
	rejectSpend(t, miner, change, "bad-dip360-format-or-budget")
	submit := func(b []byte, want string) {
		t.Helper()
		var got any
		validator.must(t, "submitblock", &got, hex.EncodeToString(b))
		if want != "" {
			if got != want {
				t.Fatalf("want %s, got %v", want, got)
			}
			awaitTip(t, validator, tip)
		} else if got != nil {
			t.Fatalf("valid block rejected: %v", got)
		}
	}
	var over []nativeTx
	for i, c := range coins {
		if c.id != 3 {
			over = append(over, nativeSpend(t, coins[i:i+1], []byte{1, 2, 3, 129, 130, 131}[len(over)%6]))
		}
	}
	submit(nativeBlock(t, parent, over), "bad-dip360-block-budget")
	// Budget preflight must win even when the first signature is invalid.
	early := slices.Clone(over)
	early[0].wire = bytes.Clone(over[0].wire)
	early[0].wire[early[0].sigStart] ^= 1
	submit(nativeBlock(t, parent, early), "bad-dip360-block-budget")
	submit(nativeBlock(t, parent, []nativeTx{bad}), "bad-dip360-signature")
	valid := nativeBlock(t, parent, []nativeTx{exact})
	// Use a distinct header so submitblock cannot de-duplicate the valid case.
	mismatch := nativeBlock(t, parent, over[:1])
	mismatch[len(mismatch)-len(over[0].wire)+over[0].sigStart] ^= 1
	submit(mismatch, "bad-witness-merkle-match")
	submit(valid, "")
	hash := hash256(valid[:80])
	slices.Reverse(hash[:])
	newTip := hex.EncodeToString(hash[:])
	awaitTip(t, validator, newTip)
	validator.must(t, "invalidateblock", nil, newTip)
	awaitTip(t, validator, tip)
	validator.must(t, "reconsiderblock", nil, newTip)
	awaitTip(t, validator, newTip)
	// All nine fit separately. One must remain pending after the first block.
	for _, tx := range over {
		miner.must(t, "sendrawtransaction", nil, hex.EncodeToString(tx.wire))
	}
	for _, want := range []int{8, 1} {
		mined := mineBlocks(t, miner, 1, 1)[0]
		var block struct{ Tx []string }
		miner.must(t, "getblock", &block, mined, 1)
		if len(block.Tx) != want+1 {
			t.Fatalf("mined %d spends, want %d", len(block.Tx)-1, want)
		}
	}
	t.Log("DIP360 native v3: 28 units accepted, 29 refused, miner split 8+1, reconnected")
}

func TestDIP360OriginalVersion(t *testing.T) {
	bin := os.Getenv("DOGECOIND_PQ")
	if bin == "" {
		t.Skip("requires the C++ PQ overlay")
	}
	miner := startNode(t, bin, options{wallet: true, pq: true, dipVersion: 2})
	_, coins := nativeFunding(t, miner, 2)
	tx := nativeSpend(t, coins[:3], 129, 2, 3)
	var id string
	miner.must(t, "sendrawtransaction", &id, hex.EncodeToString(tx.wire))
	var block struct{ Tx []string }
	miner.must(t, "getblock", &block, mineBlocks(t, miner, 1, 1)[0], 1)
	if !slices.Contains(block.Tx, id) {
		t.Fatal("missing v2 spend")
	}
}

// Only detaching the last occurrence may release the change index.
func TestDIP360MarkerRollback(t *testing.T) {
	n, _ := durableWallet(t)
	fundNativeWallet(t, n, hdNative(t, n, 3, 7, 0, 0).program(t, 3))
	script := hdNative(t, n, 3, 7, 1, 7).program(t, 3)
	var prev, raw string
	n.must(t, "getbestblockhash", &prev)
	n.must(t, "getblock", &raw, prev, 0)
	parent, err := hex.DecodeString(raw)
	if err != nil {
		t.Fatal(err)
	}
	check := func(height, next, disconnected int) {
		t.Helper()
		var id string
		n.must(t, "startdip360scan", &id, []int{7})
		s := scanResult(t, n, id)
		if s.State != "complete" || s.Height != height || s.Disconnected != disconnected || disconnected > 0 && s.Reused != height {
			t.Fatal("unexpected marker scan", s)
		}
		var b struct {
			Next      int   `json:"next_change"`
			Confirmed int64 `json:"confirmed_koinu"`
		}
		n.must(t, "getdip360hdbalance", &b, 7)
		if b.Next != next || b.Confirmed != 10*testCoin {
			t.Fatal("unexpected marker", b)
		}
		t.Logf("marker height=%d disconnected=%d prefix=%d next_change=%d confirmed=%d", height, disconnected, s.Reused, b.Next, b.Confirmed)
	}
	check(62, 0, 0)
	add := func(height byte) string {
		t.Helper()
		parent = nativeFixtureBlock(t, parent, nil, height, script)
		var result any
		n.must(t, "submitblock", &result, hex.EncodeToString(parent))
		if result != nil {
			t.Fatal("rejected", result)
		}
		h := hash256(parent[:80])
		slices.Reverse(h[:])
		id := hex.EncodeToString(h[:])
		awaitTip(t, n, id)
		return id
	}
	a := add(63)
	check(63, 8, 0)
	b := add(64)
	check(64, 8, 0)
	n.must(t, "invalidateblock", nil, b)
	awaitTip(t, n, a)
	check(63, 8, 1)
	n.must(t, "invalidateblock", nil, a)
	awaitTip(t, n, prev)
	check(62, 0, 1)
	n.must(t, "reconsiderblock", nil, b)
	awaitTip(t, n, b)
	check(64, 8, 0)
}
