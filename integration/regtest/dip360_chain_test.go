package regtest

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"
)

// Build a competing branch without an intermediate wallet scan. The cache
// must find the common ancestor by block hash, not by height or UTXO count.
func TestDIP360ChainReplacement(t *testing.T) {
	n, pass := nativeIndexWallet(t)
	var sources []hdNativeRecipient
	for i := 0; i < 3; i++ {
		sources = append(sources, hdNative(t, n, 3, 7, 0, i))
	}
	dest := hdNative(t, n, 3, 9, 0, 0)
	fundHDNative(t, n, sources)
	scan := func(read, removed int) {
		t.Helper()
		var b struct {
			Read         int `json:"blocks_read"`
			Disconnected int
			Expired      int `json:"expired_plans"`
		}
		n.must(t, "getdip360hdbalance", &b, 7)
		if b.Read != read || b.Disconnected != removed || b.Expired != 0 {
			t.Fatalf("unexpected chain update %+v", b)
		}
	}
	scan(62, 0)
	anchor := mineBlocks(t, n, 3, 1)
	scan(3, 0)
	rows := [][]any{{dest.Address, dest.ID, 8 * testCoin}}
	var p nativePlan
	n.must(t, "plandip360payment", &p, 7, rows, testCoin)
	n.must(t, "reservedip360payment", nil, 7, rows, testCoin, p.ID, 2)
	n.must(t, "invalidateblock", nil, anchor[0])
	var gen string
	n.must(t, "getnewaddress", &gen)
	var branch []string
	n.must(t, "generatetoaddress", &branch, 3, gen, 1000000, 1)
	if len(branch) != 3 || branch[0] == anchor[0] {
		t.Fatal("missing alternate branch")
	}
	scan(3, 3)
	mineBlocks(t, n, 3, 1)
	scan(3, 0)
	hdNativeBalance(t, n, 7, 12, 2)
	n = restartWallet(t, n, 68, false)
	n.must(t, "walletpassphrase", nil, pass, 300)
	scan(68, 0)
	var status string
	n.must(t, "reconciledip360payment", &status, 7, p.ID)
	if status != "reorg_review" {
		t.Fatal("released on replacement branch")
	}
	expectWalletError(t, n, -8, "senddip360hdpayment", 7, rows, testCoin, p.ID)
	n.must(t, "releasedip360payment", nil, 7, p.ID)
	hdNativeBalance(t, n, 7, 12, 12)
	t.Log("DIP360 chain: replaced three blocks at equal height, longer fork and restart preserved frozen reservation")
}

// Damage one opaque key in a disposable backup. Neither a missing forward
// link nor an orphaned reverse link may silently make an input available.
func TestDIP360ReservationIntegrity(t *testing.T) {
	n, pass := nativeIndexWallet(t)
	from := hdNative(t, n, 3, 7, 0, 0)
	dest := hdNative(t, n, 3, 9, 0, 0)
	fundNativeWallet(t, n, from.program(t, 3))
	rows := [][]any{{dest.Address, dest.ID, 8 * testCoin}}
	var p nativePlan
	n.must(t, "plandip360payment", &p, 7, rows, testCoin)
	n.must(t, "reservedip360payment", nil, 7, rows, testCoin, p.ID)
	n.must(t, "backupwallet", nil, backupName)
	raw, err := os.ReadFile(filepath.Join(n.backupDir, backupName))
	if err != nil {
		t.Fatal(err)
	}
	defer clear(raw)
	for _, name := range []string{"dpqintent1", "dpqhold1"} {
		marker := []byte(name)
		pos := bytes.Index(raw, marker)
		if pos < 0 || pos+len(marker)+32 > len(raw) {
			t.Fatal("missing reservation record")
		}
		file := &node{backupDir: t.TempDir(), stopped: true}
		raw[pos+len(marker)] ^= 1
		if err := os.WriteFile(filepath.Join(file.backupDir, backupName), raw, 0600); err != nil {
			t.Fatal(err)
		}
		raw[pos+len(marker)] ^= 1
		damaged := startNode(t, os.Getenv("DOGECOIND_NATIVE_WALLET"), options{pq: true, dipVersion: 3, wallet: true, custody: true, hdPayments: true, dipDynamic: true, restore: file, savedBackup: true})
		damaged.must(t, "walletpassphrase", nil, pass, 300)
		expectWalletError(t, damaged, -4, "getdip360hdbalance", 7)
		expectWalletError(t, damaged, -4, "plandip360payment", 7, rows, testCoin)
	}
	hdNativeBalance(t, n, 7, 10, 0)
	t.Log("DIP360 reservation audit: damaged forward and reverse links independently refused; original indefinite hold remained")
}
