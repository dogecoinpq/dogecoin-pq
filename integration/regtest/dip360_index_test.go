package regtest

import (
	"bytes"
	"crypto/rand"
	"encoding/binary"
	"encoding/hex"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func nativeIndexWallet(t *testing.T) (*node, string) { return nativeSizedWallet(t, false) }

func nativeSizedWallet(t *testing.T, large bool) (*node, string) {
	t.Helper()
	bin := os.Getenv("DOGECOIND_NATIVE_WALLET")
	if bin == "" {
		t.Skip("requires the wallet-enabled Regtest overlay")
	}
	cfg := options{pq: true, dipVersion: 3, wallet: true, custody: true, hdPayments: true}
	empty := startNode(t, bin, cfg)
	expectWalletError(t, empty, -32601, "indexdip360hd", 7)
	pass := rand.Text()
	encryptedBackup(t, empty, pass)
	cfg.restore = empty
	cfg.dipDynamic = true
	cfg.dipScale = large
	n := startNode(t, bin, cfg)
	expectWalletError(t, n, -13, "indexdip360hd", 7)
	n.must(t, "walletpassphrase", nil, pass, 600)
	n.must(t, "initdip360hd", nil)
	return n, pass
}

func TestDIP360TimedReservation(t *testing.T) {
	const plan, hold, reconcile, send = "plandip360payment", "reservedip360payment", "reconciledip360payment", "senddip360hdpayment"
	n, pass := nativeIndexWallet(t)
	var sources []hdNativeRecipient
	for i := 0; i < 3; i++ {
		sources = append(sources, hdNative(t, n, 3, 7, 0, i))
	}
	dest := hdNative(t, n, 3, 9, 0, 0)
	fundHDNative(t, n, sources)
	n.must(t, "indexdip360hd", nil, 7)
	anchor := mineBlocks(t, n, 1, 1)[0]
	rows := [][]any{{dest.Address, dest.ID, 8 * testCoin}}
	var p nativePlan
	n.must(t, plan, &p, 7, rows, testCoin)
	for _, ttl := range []int{0, 145, -1} {
		expectWalletError(t, n, -8, hold, 7, rows, testCoin, p.ID, ttl)
	}
	n.must(t, hold, nil, 7, rows, testCoin, p.ID, 2)
	expectWalletError(t, n, -8, reconcile, 8, p.ID)
	state := func(want string) {
		t.Helper()
		var got string
		n.must(t, reconcile, &got, 7, p.ID)
		if got != want {
			t.Fatalf("expected %s, got %s", want, got)
		}
	}
	state("active")
	n = restartWallet(t, n, 63, false)
	n.must(t, "walletpassphrase", nil, pass, 600)
	hdNativeBalance(t, n, 7, 12, 2)
	n.must(t, "invalidateblock", nil, anchor)
	state("reorg_review")
	hdNativeBalance(t, n, 7, 12, 2)
	expectWalletError(t, n, -8, send, 7, rows, testCoin, p.ID)
	n.must(t, "reconsiderblock", nil, anchor)
	state("active")
	expiry := mineBlocks(t, n, 2, 1)
	state("expired")
	hdNativeBalance(t, n, 7, 12, 12)
	n.must(t, "invalidateblock", nil, expiry[0])
	awaitTip(t, n, anchor)
	expectWalletError(t, n, -8, send, 7, rows, testCoin, p.ID)
	old := p.ID
	n.must(t, plan, &p, 7, rows, testCoin)
	if p.ID == old {
		t.Fatal("expired plan resurrected")
	}
	n.must(t, hold, nil, 7, rows, testCoin, p.ID, 4)
	var id string
	n.must(t, send, &id, 7, rows, testCoin, p.ID)
	block := mineBlocks(t, n, 1, 1)[0]
	state("active")
	hdNativeBalance(t, n, 9, 8, 8)
	n.must(t, "invalidateblock", nil, block)
	state("active")
	hdNativeBalance(t, n, 7, 12, 2)
	if !inPool(t, n, id) {
		t.Fatal("disconnected payment absent")
	}
	n.must(t, "reconsiderblock", nil, block)
	mineBlocks(t, n, 3, 1)
	// The inputs have been spent. Scanning another account must still
	// retire their timed reservation without needing the original plan ID.
	var sweep struct {
		Expired int `json:"expired_plans"`
		Read    int `json:"blocks_read"`
	}
	n.must(t, "getdip360hdbalance", &sweep, 9)
	if sweep.Expired != 1 || sweep.Read != 4 {
		t.Fatalf("spent hold cleanup %+v", sweep)
	}
	expectWalletError(t, n, -8, reconcile, 7, p.ID)
	hdNativeBalance(t, n, 9, 8, 8)
	// A balance scan should reap an expired available input even when
	// the caller no longer has the old plan ID at hand.
	rows = [][]any{{dest.Address, dest.ID, testCoin}}
	n.must(t, plan, &p, 7, rows, testCoin)
	n.must(t, hold, nil, 7, rows, testCoin, p.ID, 1)
	hdNativeBalance(t, n, 7, 3, 1)
	mineBlocks(t, n, 1, 1)
	hdNativeBalance(t, n, 7, 3, 3)
	expectWalletError(t, n, -8, reconcile, 7, p.ID)
	t.Log("DIP360 timed holds: restart, disconnected anchor freeze, expiry, same-tip replay refusal and submitted payment reorg")
}

// Keep the load reproducible. Timings are observations, never CI thresholds.
func TestDIP360IndexScale(t *testing.T)      { testNativeScale(t, false, 10, 1000, 10*testCoin) }
func TestDIP360HundredThousand(t *testing.T) { testNativeScale(t, true, 50, 2000, 2*testCoin) }

func testNativeScale(t *testing.T, large bool, runs, batchSize int, value int64) {
	n, pass := nativeSizedWallet(t, large)
	const account = 7
	maximum := runs * batchSize
	height := 61 + runs
	dest := hdNative(t, n, 3, 9, 0, 0)
	var programs [][]byte
	for i := 0; i < 16; i++ {
		programs = append(programs, hdNative(t, n, 3, account, 0, i).program(t, 3))
	}
	var source string
	n.must(t, "getnewaddress", &source)
	change := ownedScript(t, n, source)
	var blocks []string
	n.must(t, "generatetoaddress", &blocks, 1, source, 1000000, 0)
	var first struct{ Tx []string }
	n.must(t, "getblock", &first, blocks[0], 1)
	mineBlocks(t, n, 18, 0)
	mineBlocks(t, n, 42, 1)
	txid, vout, left := first.Tx[0], uint32(0), fixtureAmount
	le := binary.LittleEndian
	fund := func(batch int) string {
		t.Helper()
		id := wireID(t, txid)
		raw := append(le.AppendUint32(nil, 2), 1)
		raw = le.AppendUint32(append(raw, id[:]...), vout)
		raw = le.AppendUint32(append(raw, 0), 0xffffffff)
		if batch+1 < 253 {
			raw = append(raw, byte(batch+1))
		} else {
			raw = le.AppendUint16(append(raw, 253), uint16(batch+1))
		}
		for i := 0; i < batch; i++ {
			raw = append(append(le.AppendUint64(raw, uint64(value)), 34), programs[i%len(programs)]...)
		}
		left -= int64(batch)*value + testCoin
		raw = append(append(le.AppendUint64(raw, uint64(left)), 25), change...)
		raw = le.AppendUint32(raw, 0)
		n.must(t, "sendrawtransaction", &txid, signLegacy(t, n, hex.EncodeToString(raw)))
		vout = uint32(batch)
		return mineBlocks(t, n, 1, 1)[0]
	}
	for i := 0; i < runs; i++ {
		fund(batchSize)
	}
	const balance = "getdip360hdbalance"
	check := func(indexed bool, reads, disconnected int) time.Duration {
		t.Helper()
		var b struct {
			Blocks       int `json:"blocks_read"`
			Disconnected int
			Indexed      bool
			Derivations  int
			Confirmed    int64 `json:"confirmed_koinu"`
			Available    int64 `json:"available_koinu"`
		}
		start := time.Now()
		n.must(t, balance, &b, account)
		if b.Blocks != reads || b.Disconnected != disconnected || b.Indexed != indexed || (indexed && b.Derivations != 0) || (!indexed && b.Derivations != 48) || b.Confirmed != int64(maximum)*value || b.Available != b.Confirmed {
			t.Fatalf("inconsistent scan %+v", b)
		}
		return time.Since(start)
	}
	rows := [][]any{{dest.Address, dest.ID, 8*value - testCoin}}
	quote := func() string {
		var p nativePlan
		n.must(t, "plandip360payment", &p, account, rows, testCoin)
		if len(p.Inputs) != 8 || p.Change != 0 || p.ID == "" {
			t.Fatal("selection")
		}
		return p.ID
	}
	cold := check(false, height, 0)
	plan := quote()
	start := time.Now()
	var entries int
	n.must(t, "indexdip360hd", &entries, account)
	build := time.Since(start)
	if entries != 256 {
		t.Fatal("incomplete page")
	}
	var warm time.Duration
	for i := 0; i < 3; i++ {
		warm += check(true, 0, 0)
	}
	start = time.Now()
	if quote() != plan {
		t.Fatal("index changed preview")
	}
	preview := time.Since(start)
	var other struct{ Indexed bool }
	n.must(t, balance, &other, 9)
	if other.Indexed {
		t.Fatal("cross-account page")
	}
	n = restartWallet(t, n, height, false)
	n.must(t, "walletpassphrase", nil, pass, 600)
	check(true, height, 0)
	if quote() != plan {
		t.Fatal("restart changed preview")
	}
	block := fund(1)
	expectWalletError(t, n, -4, balance, account)
	expectWalletError(t, n, -4, "plandip360payment", account, rows, testCoin)
	n.must(t, "invalidateblock", nil, block)
	check(true, 0, 1)
	n.must(t, "cleardip360index", nil, account)
	check(false, 0, 0)
	t.Logf("DIP360 index %d UTXOs: cold %s, build %s, warm mean %s (3 runs), 8-input preview %s, 48 to 0 derivations, %d refused and rollback restored, %d initial block reads and zero warm reads", maximum, cold, build, warm/3, preview, maximum+1, height)
}

func TestDIP360IndexRecovery(t *testing.T) {
	n, pass := nativeIndexWallet(t)
	var original issuedNative
	n.must(t, "getnewdip360hdrecipient", &original, 7)
	n.must(t, "indexdip360hd", nil, 7)
	n.must(t, "backupwallet", nil, backupName)
	data, err := os.ReadFile(filepath.Join(n.backupDir, backupName))
	if err != nil {
		t.Fatal(err)
	}
	defer clear(data)
	marker := []byte("DPQ-INDX-v1\x00")
	if !bytes.Contains(data, marker) || bytes.Contains(data, original.program(t, 3)[2:]) {
		t.Fatal("missing or plaintext index")
	}
	// Change the first ciphertext byte of each page in this disposable copy.
	for rest := data; ; {
		i := bytes.Index(rest, marker)
		if i < 0 {
			break
		}
		rest = rest[i+len(marker):]
		if len(rest) < 13 {
			t.Fatal("truncated page")
		}
		rest[12] ^= 1
	}
	damaged := &node{backupDir: t.TempDir(), stopped: true}
	if err := os.WriteFile(filepath.Join(damaged.backupDir, backupName), data, 0600); err != nil {
		t.Fatal(err)
	}
	cfg := options{pq: true, dipVersion: 3, wallet: true, custody: true, hdPayments: true, dipDynamic: true, restore: damaged, savedBackup: true}
	repaired := startNode(t, os.Getenv("DOGECOIND_NATIVE_WALLET"), cfg)
	repaired.must(t, "walletpassphrase", nil, pass, 300)
	expectWalletError(t, repaired, -4, "getdip360hdbalance", 7)
	expectWalletError(t, repaired, -4, "getnewdip360hdrecipient", 7)
	repaired.must(t, "cleardip360index", nil, 7)
	repaired.must(t, "indexdip360hd", nil, 7)
	if hdNative(t, repaired, 3, 7, 0, original.Index) != original.hdNativeRecipient {
		t.Fatal("recovery changed address")
	}
	var next issuedNative
	repaired.must(t, "getnewdip360hdrecipient", &next, 7)
	if next.Index != original.Index+1 {
		t.Fatal("reused receive path")
	}
	t.Log("DIP360 index recovery: damaged ciphertext rejected, rebuilt page retained issuance markers")
}
