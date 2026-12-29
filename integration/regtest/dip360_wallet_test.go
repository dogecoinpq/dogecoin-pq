package regtest

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/dogecoinpq/dogecoin-pq/pkg/dip360"
)

type nativeRecipient struct {
	Script string
	ID     string `json:"recipient_id"`
}

func (r nativeRecipient) program(t *testing.T, version byte) []byte {
	t.Helper()
	b, err := hex.DecodeString(r.Script)
	h := sha256.Sum256(append([]byte("dogecoin-pq:regtest:dip360-recipient:v1\x00"), b...))
	if err != nil || len(b) != 34 || b[0] != 0x50+version || b[1] != 32 || r.ID != hex.EncodeToString(h[:]) {
		t.Fatal("wrong native request")
	}
	return b
}

func nativeBalance(t *testing.T, n *node, slot int, id string, value, available int64) {
	t.Helper()
	var result struct {
		Block     string `json:"bestblock"`
		Confirmed int64  `json:"confirmed_koinu"`
		Available int64  `json:"available_koinu"`
		Outputs   []struct {
			Txid      string
			Vout      int
			Value     int64 `json:"value_koinu"`
			Available bool
		}
	}
	n.must(t, "getdip360balance", &result, slot)
	var tip string
	n.must(t, "getbestblockhash", &tip)
	if result.Block != tip || result.Confirmed != value || result.Available != available {
		t.Fatal("wrong native balance or tip")
	}
	if id == "" {
		if len(result.Outputs) != 0 {
			t.Fatal("unexpected native coin")
		}
		return
	}
	if len(result.Outputs) != 1 {
		t.Fatal("expected one native coin")
	}
	o := result.Outputs[0]
	if o.Txid != id || o.Vout != 0 || o.Value != value || o.Available != (available > 0) {
		t.Fatal("wrong native outpoint")
	}
}

func fundNativeWallet(t *testing.T, n *node, script []byte) string {
	var src string
	n.must(t, "getnewaddress", &src)
	var history []string
	n.must(t, "generatetoaddress", &history, 1, src, 1000000, 0)
	var first struct{ Tx []string }
	n.must(t, "getblock", &first, history[0], 1)
	mineBlocks(t, n, 18, 0)
	mineBlocks(t, n, 42, 1)
	le := binary.LittleEndian
	coin := wireID(t, first.Tx[0])
	raw := append(le.AppendUint32(nil, 2), 1)
	raw = le.AppendUint32(append(raw, coin[:]...), 0)
	raw = append(le.AppendUint32(append(raw, 0), 0xffffffff), 2)
	raw = append(append(le.AppendUint64(raw, 10*testCoin), 34), script...)
	raw = append(le.AppendUint64(raw, uint64(fixtureAmount-11*testCoin)), 25)
	raw = le.AppendUint32(append(raw, ownedScript(t, n, src)...), 0)
	var txid string
	n.must(t, "sendrawtransaction", &txid, signLegacy(t, n, hex.EncodeToString(raw)))
	mineBlocks(t, n, 1, 1)
	checkCoin(t, n, txid, 0, script, 10)
	return txid
}

func checkNativeWire(t *testing.T, receiver *node, id, parent string, input, output []byte, value uint64) {
	t.Helper()
	awaitNode(t, "wallet witness relay", func() bool { return inPool(t, receiver, id) })
	var raw string
	receiver.must(t, "getrawtransaction", &raw, id)
	b, err := hex.DecodeString(raw)
	if err != nil || len(b) < 92 || b[6] != 1 || b[48] != 1 || b[57] != 34 || !bytes.Equal(b[58:92], output) {
		t.Fatal("wrong native transfer")
	}
	var p dip360.OutPoint
	h := wireID(t, parent)
	copy(p[:], h[:])
	cost, err := dip360.VerifyTransaction(dip360.ProposedV3, b, map[dip360.OutPoint]dip360.Coin{p: {Koinu: value, ScriptPubKey: input}}, 4_000_000, 28)
	if err != nil || cost.FeeKoinu != testCoin || cost.Units != 3 {
		t.Fatal("Go rejected wallet spend")
	}
}

func TestDIP360NativeWallet(t *testing.T) {
	bin := os.Getenv("DOGECOIND_NATIVE_WALLET")
	if bin == "" {
		t.Skip("requires the wallet-enabled Core overlay")
	}
	const create, lookup, send = "createdip360key", "getdip360recipient", "senddip360payment"
	off := startNode(t, bin, options{pq: true, dipVersion: 3, wallet: true})
	for _, name := range []string{create, lookup, send, "getdip360balance"} {
		expectWalletError(t, off, -32601, name)
	}
	cfg := options{pq: true, dipVersion: 3, custody: true, wallet: true, listen: true}
	newWallet := func() (*node, string) {
		opts := cfg
		empty := startNode(t, bin, opts)
		expectWalletError(t, empty, -15, create, 0)
		pass := rand.Text()
		encryptedBackup(t, empty, pass)
		opts.restore = empty
		n := startNode(t, bin, opts)
		expectWalletError(t, n, -13, create, 0)
		n.must(t, "walletpassphrase", nil, pass, 300)
		return n, pass
	}
	a, pass := newWallet()
	b, secret := newWallet()
	var src, back, dest, restored nativeRecipient
	a.must(t, create, &src, 0)
	a.must(t, create, &back, 255)
	b.must(t, create, &dest, 0)
	if src == dest || src == back {
		t.Fatal("reused native key")
	}
	expectWalletError(t, a, -4, create, 0)
	expectWalletError(t, a, -8, create, 256)
	expectWalletError(t, a, -4, lookup, 1)
	expectWalletError(t, a, -32601, "createdualkey", 0)
	source, receive, ret := src.program(t, 3), dest.program(t, 3), back.program(t, 3)
	// Restore the recipient before funding, then spend with the recovered key.
	opts := cfg
	opts.restore = b
	v2 := opts
	v2.dipVersion = 2
	other := startNode(t, bin, v2)
	other.must(t, "walletpassphrase", nil, secret, 300)
	expectWalletError(t, other, -4, lookup, 0)
	other.must(t, create, &restored, 0)
	if bytes.Equal(restored.program(t, 2)[2:], receive[2:]) {
		t.Fatal("version shared a key")
	}
	b = startNode(t, bin, opts)
	b.must(t, "walletpassphrase", nil, secret, 300)
	b.must(t, lookup, &restored, 0)
	if restored != dest {
		t.Fatal("backup changed native recipient")
	}
	parent := fundNativeWallet(t, a, source)
	nativeBalance(t, a, 0, parent, 10*testCoin, 10*testCoin)
	var tip string
	a.must(t, "getbestblockhash", &tip)
	b.must(t, "addnode", nil, a.peer, "onetry")
	awaitTip(t, b, tip)
	args := []any{parent, 0, 0, dest.Script, strings.ToUpper(dest.ID), 10 * testCoin, testCoin}
	for _, bad := range []struct {
		index int
		value any
	}{{1, 1}, {2, 255}, {3, src.Script}, {4, src.ID}, {5, 9 * testCoin}, {6, 0}, {6, 10 * testCoin}} {
		copyArgs := append([]any(nil), args...)
		copyArgs[bad.index] = bad.value
		expectWalletError(t, a, -8, send, copyArgs...)
	}
	expectWalletError(t, a, -8, send, parent, 0, 0, src.Script, src.ID, 10*testCoin, testCoin)
	a.must(t, "walletlock", nil)
	expectWalletError(t, a, -13, send, args...)
	expectWalletError(t, a, -13, "getdip360balance", 0)
	a.must(t, "walletpassphrase", nil, pass, 300)
	lock := []map[string]any{{"txid": parent, "vout": 0}}
	a.must(t, "lockunspent", nil, false, lock)
	nativeBalance(t, a, 0, parent, 10*testCoin, 0)
	expectWalletError(t, a, -8, send, args...)
	a.must(t, "lockunspent", nil, true, lock)
	var id string
	a.must(t, send, &id, args...)
	expectWalletError(t, a, -8, send, args...)
	nativeBalance(t, a, 0, parent, 10*testCoin, 0)
	checkNativeWire(t, b, id, parent, source, receive, 10*testCoin)
	nativeBalance(t, b, 0, "", 0, 0)
	block := mineBlocks(t, b, 1, 1)[0]
	awaitTip(t, a, block)
	nativeBalance(t, a, 0, "", 0, 0)
	nativeBalance(t, b, 0, id, 9*testCoin, 9*testCoin)
	a.must(t, "invalidateblock", nil, block)
	awaitTip(t, a, tip)
	nativeBalance(t, a, 0, parent, 10*testCoin, 0)
	a.must(t, "reconsiderblock", nil, block)
	awaitTip(t, a, block)
	nativeBalance(t, a, 0, "", 0, 0)
	var reply string
	b.must(t, send, &reply, id, 0, 0, back.Script, back.ID, 9*testCoin, testCoin)
	checkNativeWire(t, a, reply, id, receive, ret, 9*testCoin)
	awaitTip(t, b, mineBlocks(t, a, 1, 1)[0])
	nativeBalance(t, a, 255, reply, 8*testCoin, 8*testCoin)
	nativeBalance(t, b, 0, "", 0, 0)
	t.Log("DIP360 wallet: encrypted backup, two real native P2P payments, Go verification, reorg, 10 -> 9 -> 8 DOGE")
	// A corrupted authentication tag in a disposable backup must fail closed.
	a.must(t, "backupwallet", nil, backupName)
	file := filepath.Join(a.backupDir, backupName)
	data, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(data)
	marker := []byte("DPQ-SLOT-v1\x00")
	count := 0
	for rest := data; ; {
		pos := bytes.Index(rest, marker)
		if pos < 0 {
			break
		}
		end := pos + len(marker) + 60
		if end > len(rest) {
			t.Fatal("incomplete record")
		}
		rest[end-1] ^= 1
		rest = rest[end:]
		count++
	}
	if count < 2 || os.WriteFile(file, data, 0600) != nil {
		t.Fatal("failed to prepare damaged records")
	}
	cfg.restore = a
	cfg.savedBackup = true
	damaged := startNode(t, bin, cfg)
	damaged.must(t, "walletpassphrase", nil, pass, 120)
	expectWalletError(t, damaged, -4, lookup, 0)
	expectWalletError(t, damaged, -4, lookup, 255)
	expectWalletError(t, damaged, -4, create, 0)
}
