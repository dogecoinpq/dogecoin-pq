package regtest

import (
	"bytes"
	"crypto/rand"
	"encoding/binary"
	"encoding/hex"
	"os"
	"strings"
	"testing"

	"github.com/dogecoinpq/dogecoin-pq/pkg/address"
	"github.com/dogecoinpq/dogecoin-pq/pkg/dip360"
)

type hdNativeRecipient struct {
	nativeRecipient
	Address string
}

func hdNative(t *testing.T, n *node, v byte, account, branch, index int) hdNativeRecipient {
	t.Helper()
	var r hdNativeRecipient
	n.must(t, "getdip360hdrecipient", &r, account, branch, index)
	p, e := address.DecodeDIP360Regtest(r.Address, v)
	if e != nil || !bytes.Equal(p[:], r.program(t, v)[2:]) {
		t.Fatal("C++ and Go addresses differ")
	}
	return r
}

func hdNativeBalance(t *testing.T, n *node, account int, confirmed, available int64) {
	t.Helper()
	var b struct {
		Confirmed int64  `json:"confirmed_koinu"`
		Available int64  `json:"available_koinu"`
		Block     string `json:"bestblock"`
	}
	n.must(t, "getdip360hdbalance", &b, account)
	var tip string
	n.must(t, "getbestblockhash", &tip)
	if b.Confirmed != confirmed*testCoin || b.Available != available*testCoin || b.Block != tip {
		t.Fatalf("wrong HD balance %+v", b)
	}
}

func fundHDNative(t *testing.T, n *node, receivers []hdNativeRecipient) string {
	t.Helper()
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
	raw = append(le.AppendUint32(append(raw, 0), 0xffffffff), 20)
	for i, v := range []uint64{6, 4, 2} {
		raw = append(append(le.AppendUint64(raw, v*testCoin), 34), receivers[i].program(t, 3)...)
	}
	// A separate account has seen all sixteen change programs.
	for i := 0; i < 16; i++ {
		r := hdNative(t, n, 3, 11, 1, i)
		raw = append(append(le.AppendUint64(raw, 2*testCoin), 34), r.program(t, 3)...)
	}
	raw = append(le.AppendUint64(raw, uint64(fixtureAmount-45*testCoin)), 25)
	raw = le.AppendUint32(append(raw, ownedScript(t, n, src)...), 0)
	var id string
	n.must(t, "sendrawtransaction", &id, signLegacy(t, n, hex.EncodeToString(raw)))
	mineBlocks(t, n, 1, 1)
	return id
}

type nativePlan struct {
	ID     string `json:"plan_id"`
	Inputs []struct {
		Txid string
		Vout uint32
	}
	Change  int64  `json:"change_koinu"`
	Address string `json:"change_address"`
}

func TestDIP360HDWallet(t *testing.T) {
	bin := os.Getenv("DOGECOIND_NATIVE_WALLET")
	if bin == "" {
		t.Skip("requires the wallet-enabled Core overlay")
	}
	const initHD, get, plan, send = "initdip360hd", "getdip360hdrecipient", "plandip360payment", "senddip360hdpayment"
	cfg := options{pq: true, dipVersion: 3, custody: true, wallet: true, listen: true}
	off := startNode(t, bin, cfg)
	for _, name := range []string{initHD, get, plan, send, "getdip360hdbalance"} {
		expectWalletError(t, off, -32601, name)
	}
	cfg.hdPayments = true
	fresh := func() (*node, string) {
		o := cfg
		empty := startNode(t, bin, o)
		expectWalletError(t, empty, -15, initHD)
		pass := rand.Text()
		encryptedBackup(t, empty, pass)
		o.restore = empty
		n := startNode(t, bin, o)
		expectWalletError(t, n, -13, initHD)
		n.must(t, "walletpassphrase", nil, pass, 300)
		n.must(t, initHD, nil)
		expectWalletError(t, n, -4, initHD)
		return n, pass
	}
	a, pass := fresh()
	b, _ := fresh()
	opts := cfg
	opts.restore = a
	opts.dipVersion = 2
	other := startNode(t, bin, opts)
	other.must(t, "walletpassphrase", nil, pass, 300)
	expectWalletError(t, other, -4, get, 7, 0, 0)
	other.must(t, initHD, nil)
	v2 := hdNative(t, other, 2, 7, 0, 0)
	a.must(t, "backupwallet", nil, backupName)
	src := []hdNativeRecipient{hdNative(t, a, 3, 7, 0, 0), hdNative(t, a, 3, 7, 0, 1), hdNative(t, a, 3, 7, 0, 15)}
	change := hdNative(t, a, 3, 7, 1, 0)
	x, y := hdNative(t, b, 3, 9, 0, 0), hdNative(t, b, 3, 9, 0, 1)
	if change == src[0] || hdNative(t, a, 3, 8, 0, 0) == src[0] {
		t.Fatal("path collision")
	}
	expectWalletError(t, a, -8, get, 7, 0, 16)
	expectWalletError(t, a, -8, get, 7, 2, 0)
	parent := fundHDNative(t, a, src)
	hdNativeBalance(t, a, 7, 12, 12)
	hdNativeBalance(t, a, 8, 0, 0)
	var tip string
	a.must(t, "getbestblockhash", &tip)
	b.must(t, "addnode", nil, a.peer, "onetry")
	awaitTip(t, b, tip)
	rows := [][]any{{strings.ToUpper(x.Address), strings.ToUpper(x.ID), 5 * testCoin}, {y.Address, y.ID, 3 * testCoin}}
	badCheck := x.Address[:63] + "q"
	if badCheck == x.Address {
		badCheck = x.Address[:63] + "p"
	}
	for _, bad := range [][]any{{v2.Address, v2.ID, testCoin}, {badCheck, x.ID, testCoin}, {"R" + x.Address[1:], x.ID, testCoin}, {x.Address, y.ID, testCoin}, {x.Address, x.ID, 1}, {x.Address, x.ID, -1}, {src[0].Address, src[0].ID, testCoin}} {
		expectWalletError(t, a, -8, plan, 7, [][]any{bad}, testCoin)
	}
	expectWalletError(t, a, -8, plan, 7, [][]any{rows[0], rows[0]}, testCoin)
	expectWalletError(t, a, -8, plan, 7, rows, 0)
	var p nativePlan
	hdNativeBalance(t, a, 11, 32, 32)
	expectWalletError(t, a, -8, plan, 11, [][]any{{x.Address, x.ID, 2 * testCoin}}, testCoin)
	a.must(t, plan, &p, 11, [][]any{{x.Address, x.ID, 3 * testCoin}}, testCoin)
	if len(p.Inputs) != 2 || p.Change != 0 || p.Address != "" {
		t.Fatal("exact match should not require a free change address")
	}
	// A one-koinu remainder must not silently increase the explicit fee.
	a.must(t, plan, &p, 7, [][]any{{x.Address, x.ID, 5*testCoin - 1}}, testCoin)
	if p.Change != 2*testCoin+1 || len(p.Inputs) != 2 {
		t.Fatal("failed to skip dust change")
	}
	a.must(t, plan, &p, 7, rows, testCoin)
	if len(p.Inputs) != 2 || p.Inputs[0].Txid != parent || p.Inputs[1].Txid != parent || p.Inputs[0].Vout != 0 || p.Inputs[1].Vout != 1 || p.Address != change.Address || p.Change != testCoin {
		t.Fatal("selection mismatch")
	}
	expectWalletError(t, a, -8, send, 7, rows, testCoin, strings.Repeat("0", 64))
	expectWalletError(t, a, -8, send, 7, [][]any{rows[1], rows[0]}, testCoin, p.ID)
	lock := []map[string]any{{"txid": parent, "vout": 0}}
	a.must(t, "lockunspent", nil, false, lock)
	hdNativeBalance(t, a, 7, 12, 6)
	expectWalletError(t, a, -8, send, 7, rows, testCoin, p.ID)
	a.must(t, "lockunspent", nil, true, lock)
	a.must(t, "walletlock", nil)
	expectWalletError(t, a, -13, send, 7, rows, testCoin, p.ID)
	a.must(t, "walletpassphrase", nil, pass, 300)
	awaitTip(t, b, mineBlocks(t, a, 1, 1)[0])
	var before int
	a.must(t, "getblockcount", &before)
	expectWalletError(t, a, -8, send, 7, rows, testCoin, p.ID)
	a.must(t, plan, &p, 7, rows, testCoin)
	var id string
	a.must(t, send, &id, 7, rows, testCoin, p.ID)
	expectWalletError(t, a, -8, send, 7, rows, testCoin, p.ID)
	hdNativeBalance(t, a, 7, 12, 2)
	awaitNode(t, "native HD relay", func() bool { return inPool(t, b, id) })
	var raw string
	b.must(t, "getrawtransaction", &raw, id)
	wire, err := hex.DecodeString(raw)
	if err != nil || len(wire) < 220 || wire[6] != 2 || wire[89] != 3 {
		t.Fatal("unexpected HD wire layout")
	}
	for i, r := range []hdNativeRecipient{x, y, change} {
		off := 90 + i*43
		if binary.LittleEndian.Uint64(wire[off:]) != []uint64{5, 3, 1}[i]*testCoin || !bytes.Equal(wire[off+9:off+43], r.program(t, 3)) {
			t.Fatal("wrong payment outputs")
		}
	}
	coins := map[dip360.OutPoint]dip360.Coin{}
	h := wireID(t, parent)
	for i, v := range []uint64{6, 4} {
		var point dip360.OutPoint
		copy(point[:], h[:])
		binary.LittleEndian.PutUint32(point[32:], uint32(i))
		coins[point] = dip360.Coin{Koinu: v * testCoin, ScriptPubKey: src[i].program(t, 3)}
	}
	cost, err := dip360.VerifyTransaction(dip360.ProposedV3, wire, coins, 4_000_000, 28)
	if err != nil || cost.Units != 6 || cost.FeeKoinu != testCoin {
		t.Fatalf("Go HD verification failed: %v", err)
	}
	block := mineBlocks(t, b, 1, 1)[0]
	awaitTip(t, a, block)
	hdNativeBalance(t, a, 7, 3, 3)
	hdNativeBalance(t, b, 9, 8, 8)
	opts = cfg
	opts.restore = a
	opts.savedBackup = true
	recovered := startNode(t, bin, opts)
	recovered.must(t, "walletpassphrase", nil, pass, 300)
	recovered.must(t, "addnode", nil, b.peer, "onetry")
	awaitTip(t, recovered, block)
	if hdNative(t, recovered, 3, 7, 1, 0) != change {
		t.Fatal("backup changed path")
	}
	hdNativeBalance(t, recovered, 7, 3, 3)
	// Restore a newer backup to the tip before the first spend. Even with
	// neither the spend nor its change in view, the committed marker survives.
	opts.savedBackup = false
	rewound := startNode(t, bin, opts)
	rewound.must(t, "walletpassphrase", nil, pass, 300)
	for height := 1; height <= before; height++ {
		var hash string
		a.must(t, "getblockhash", &hash, height)
		transfer(t, a, rewound, []string{hash})
	}
	rewound.must(t, plan, &p, 7, rows, testCoin)
	if p.Address != hdNative(t, rewound, 3, 7, 1, 1).Address {
		t.Fatal("reused reserved change after rewind")
	}
	exact := [][]any{{x.Address, x.ID, 2 * testCoin}}
	recovered.must(t, plan, &p, 7, exact, testCoin)
	if len(p.Inputs) != 2 || p.Change != 0 || p.Address != "" {
		t.Fatal("expected exact match with recovered change")
	}
	recovered.must(t, send, &id, 7, exact, testCoin, p.ID)
	awaitNode(t, "recovered spend", func() bool { return inPool(t, b, id) })
	awaitTip(t, recovered, mineBlocks(t, b, 1, 1)[0])
	hdNativeBalance(t, recovered, 7, 0, 0)
	hdNativeBalance(t, b, 9, 10, 10)
	t.Log("DIP360 HD: 6+4 -> 5+3+1 change +1 fee, Go verified; pre-funding backup spent 2+1 -> 2 +1 fee")
}
