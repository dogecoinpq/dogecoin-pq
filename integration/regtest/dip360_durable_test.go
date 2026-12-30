package regtest

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestDIP360DurableScan(t *testing.T) {
	n, pass := durableWallet(t)
	from := hdNative(t, n, 3, 7, 0, 0)
	fundNativeWallet(t, n, from.program(t, 3))
	const start, get, clearBlocks = "startdip360scan", "getdip360scan", "cleardip360blocks"
	scan := func(read, restored int) string {
		t.Helper()
		var id, tip string
		n.must(t, "getbestblockhash", &tip)
		n.must(t, start, &id, 7)
		s := scanResult(t, n, id)
		if s.State != "complete" || s.Confirmed == nil || *s.Confirmed != 10*testCoin || s.BestBlock != tip || s.Read != read || s.Restored != restored {
			t.Fatalf("wrong scan %s read=%d restored=%d", s.State, s.Read, s.Restored)
		}
		return id
	}
	id := scan(62, 0)
	n.must(t, "walletlock", nil)
	expectWalletError(t, n, -13, get, id)
	n.must(t, "walletpassphrase", nil, pass, 300)
	expectWalletError(t, n, -8, get, id)
	n = restartWallet(t, n, 62, false)
	n.must(t, "walletpassphrase", nil, pass, 300)
	scan(0, 62)
	tail := mineBlocks(t, n, 3, 1)
	scan(3, 0)
	n.must(t, "invalidateblock", nil, tail[0])
	var alt string
	n.must(t, "getnewaddress", &alt)
	var other []string
	n.must(t, "generatetoaddress", &other, 3, alt, 1000000, 1)
	if len(other) != 3 || other[0] == tail[0] {
		t.Fatal("missing alternate branch")
	}
	n = restartWallet(t, n, 65, false)
	n.must(t, "walletpassphrase", nil, pass, 300)
	scan(3, 62)
	// Force exit after a cleanly persisted prefix; memory-only state is lost.
	n = restartWallet(t, n, 65, true)
	n.must(t, "walletpassphrase", nil, pass, 300)
	scan(0, 65)
	n.must(t, clearBlocks, nil)
	var active string
	n.must(t, start, &active, 7)
	n.must(t, "canceldip360scan", nil, active)
	if s := scanResult(t, n, active); s.State != "cancelled" && s.State != "complete" {
		t.Fatal("unexpected cancellation state")
	}
	n.must(t, clearBlocks, nil)
	scan(65, 0)
	// Only corrupt a test backup. Hold the original chain fixed while
	// checking both asynchronous and foreground rejection and recovery.
	n.must(t, "backupwallet", nil, backupName)
	data, err := os.ReadFile(filepath.Join(n.backupDir, backupName))
	if err != nil {
		t.Fatal(err)
	}
	defer clear(data)
	marker := []byte("DPQ-BLK-v1")
	count := 0
	for rest := data; ; {
		i := bytes.Index(rest, marker)
		if i < 0 {
			break
		}
		rest = rest[i+len(marker):]
		if len(rest) < 13 {
			t.Fatal("short record")
		}
		rest[12] ^= 1
		count++
	}
	if count < 65 {
		t.Fatal("missing record", count)
	}
	file := &node{backupDir: t.TempDir(), stopped: true}
	if err := os.WriteFile(filepath.Join(file.backupDir, backupName), data, 0600); err != nil {
		t.Fatal(err)
	}
	damaged := startNode(t, os.Getenv("DOGECOIND_NATIVE_WALLET"), options{pq: true, wallet: true, custody: true, dipVersion: 3, hdPayments: true, dipDynamic: true, dipPersist: true, restore: file, savedBackup: true})
	var hashes []string
	for h := 1; h <= 65; h++ {
		var hash string
		n.must(t, "getblockhash", &hash, h)
		hashes = append(hashes, hash)
	}
	transfer(t, n, damaged, hashes)
	n = damaged
	n.must(t, "walletpassphrase", nil, pass, 300)
	n.must(t, start, &active, 7)
	if s := scanResult(t, n, active); s.State != "failed" {
		t.Fatal("damaged index accepted")
	}
	expectWalletError(t, n, -4, "getdip360hdbalance", 7)
	n.must(t, clearBlocks, nil)
	scan(65, 0)
	t.Log("DIP360 durable: clean restart 62 restored, equal-height fork 62 restored + 3 reads, forced restart 65 restored, lock invalidation, damaged record rejected and rebuilt")
}

func TestDIP360SweepBatches(t *testing.T) {
	n, _ := durableWallet(t)
	var sources []hdNativeRecipient
	for i := 0; i < 3; i++ {
		sources = append(sources, hdNative(t, n, 3, 7, 0, i))
	}
	fundHDNative(t, n, sources)
	dest := hdNative(t, n, 3, 9, 0, 0)
	rows := [][]any{{dest.Address, dest.ID, testCoin}}
	var plans []string
	// Account 11 has sixteen separate two-coin outputs in this fixture.
	for i := 0; i < 16; i++ {
		var p nativePlan
		n.must(t, "plandip360payment", &p, 11, rows, testCoin)
		n.must(t, "reservedip360payment", nil, 11, rows, testCoin, p.ID, 2)
		plans = append(plans, p.ID)
	}
	hdNativeBalance(t, n, 11, 32, 0)
	mineBlocks(t, n, 2, 1)
	var b struct {
		Expired int `json:"expired_plans"`
		Commits int `json:"expiry_commits"`
	}
	n.must(t, "getdip360hdbalance", &b, 7)
	if b.Expired != 16 || b.Commits != 1 {
		t.Fatalf("unexpected expiry %+v", b)
	}
	hdNativeBalance(t, n, 11, 32, 32)
	for _, id := range plans {
		expectWalletError(t, n, -8, "reconciledip360payment", 11, id)
	}
	t.Log("DIP360 sweep: 16 real reservations retired in one synchronous commit")
}

func TestDIP360ReservationChunkBoundary(t *testing.T) {
	n, pass := durableWallet(t)
	from := hdNative(t, n, 3, 7, 0, 0)
	dest := hdNative(t, n, 3, 9, 0, 0)
	var source string
	n.must(t, "getnewaddress", &source)
	var blocks []string
	n.must(t, "generatetoaddress", &blocks, 1, source, 1000000, 0)
	var first struct{ Tx []string }
	n.must(t, "getblock", &first, blocks[0], 1)
	mineBlocks(t, n, 18, 0)
	mineBlocks(t, n, 42, 1)
	id := wireID(t, first.Tx[0])
	le := binary.LittleEndian
	raw := append(le.AppendUint32(nil, 2), 1)
	raw = le.AppendUint32(append(raw, id[:]...), 0)
	raw = append(le.AppendUint32(append(raw, 0), 0xffffffff), 131)
	for i := 0; i < 130; i++ {
		raw = append(append(le.AppendUint64(raw, 2*testCoin), 34), from.program(t, 3)...)
	}
	raw = append(append(le.AppendUint64(raw, uint64(fixtureAmount-261*testCoin)), 25), ownedScript(t, n, source)...)
	raw = le.AppendUint32(raw, 0)
	n.must(t, "sendrawtransaction", nil, signLegacy(t, n, hex.EncodeToString(raw)))
	mineBlocks(t, n, 1, 1)
	rows := [][]any{{dest.Address, dest.ID, testCoin}}
	var pinned string
	for i := 0; i < 130; i++ {
		var p nativePlan
		n.must(t, "plandip360payment", &p, 7, rows, testCoin)
		if i == 0 {
			pinned = p.ID
			n.must(t, "reservedip360payment", nil, 7, rows, testCoin, p.ID)
		} else {
			n.must(t, "reservedip360payment", nil, 7, rows, testCoin, p.ID, 2)
		}
	}
	hdNativeBalance(t, n, 7, 260, 0)
	n = restartWallet(t, n, 62, false)
	n.must(t, "walletpassphrase", nil, pass, 300)
	mineBlocks(t, n, 2, 1)
	n = restartWallet(t, n, 64, false)
	n.must(t, "walletpassphrase", nil, pass, 300)
	var b struct {
		Read      int   `json:"blocks_read"`
		Restored  int   `json:"blocks_restored"`
		Expired   int   `json:"expired_plans"`
		Commits   int   `json:"expiry_commits"`
		Available int64 `json:"available_koinu"`
	}
	start := time.Now()
	n.must(t, "getdip360hdbalance", &b, 7)
	if b.Read != 2 || b.Restored != 62 || b.Expired != 129 || b.Commits != 3 || b.Available != 258*testCoin {
		t.Fatalf("wrong sweep %+v", b)
	}
	t.Logf("129 real expirations in three transactions (64+64+1), one indefinite hold intact, 62 restored + 2 disk reads in %s", time.Since(start))
	n = restartWallet(t, n, 64, true)
	n.must(t, "walletpassphrase", nil, pass, 300)
	hdNativeBalance(t, n, 7, 260, 258)
	n.must(t, "releasedip360payment", nil, 7, pinned)
	hdNativeBalance(t, n, 7, 260, 260)
}
