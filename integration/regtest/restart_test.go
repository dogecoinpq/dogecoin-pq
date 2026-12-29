package regtest

import (
	"os"
	"os/exec"
	"testing"
	"time"
)

// Reopen only the disposable child we launched, with the same private data
// directory, database logs and loopback configuration. No wallet copy.
func restartWallet(t *testing.T, old *node, height int, abrupt bool) *node {
	t.Helper()
	if abrupt {
		if err := old.child.Process.Kill(); err != nil {
			t.Fatal(err)
		}
	} else {
		old.must(t, "stop", nil)
	}
	select {
	case err := <-old.done:
		old.stopped = true
		if abrupt != (err != nil) {
			t.Fatalf("unexpected child exit: %v", err)
		}
	case <-time.After(20 * time.Second):
		t.Fatal("child did not exit")
	}
	old.client.CloseIdleConnections()
	cmd := exec.Command(old.child.Path, old.child.Args[1:]...)
	cmd.Env = old.child.Env
	n := &node{url: old.url, auth: old.auth, client: old.client, walletFile: old.walletFile, backupDir: old.backupDir}
	return runTestNode(t, n, cmd, false, height)
}

func TestParallelScanRestart(t *testing.T) {
	bin := os.Getenv("DOGECOIND_NATIVE_WALLET")
	if bin == "" {
		t.Skip("requires the wallet-enabled Regtest overlay")
	}
	opts := options{wallet: true, pq: true, dual: true, custody: true, hdPayments: true, multiDual: true}
	w, pass := newSelectionWallet(t, bin, opts, false)
	mineBlocks(t, w, 19, 0)
	mineBlocks(t, w, 28, 1)
	// Flush the chain before starting the checkpoint experiment.
	w = restartWallet(t, w, 47, false)
	w.must(t, "walletpassphrase", nil, pass, 300)
	accounts := []int{9, 7, 17, 4}
	const auto = "startdualautoscan"
	const restore = "restoredualautoscan"
	const discard = "discarddualautoscan"
	for _, bad := range [][]int{{9, 7, 17, 9}, {9, 7, 17, 4, 3}} {
		expectWalletError(t, w, -8, auto, bad, 16, 1)
	}
	var ids []string
	w.must(t, "startdualbatch", &ids, accounts, 16, 1)
	if len(ids) != 4 {
		t.Fatal("missing scan handles")
	}
	for _, id := range ids {
		if waitScan(t, w, id, "paused").Height != 16 {
			t.Fatal("unexpected pause")
		}
	}
	expectWalletError(t, w, -8, auto, accounts, 16, 1)
	for _, id := range ids {
		w.must(t, "resumedualscan", nil, id)
		if waitScan(t, w, id, "paused").Height != 32 {
			t.Fatal("wrong prefix")
		}
		w.must(t, "resumedualscan", nil, id)
		waitScan(t, w, id, "complete")
	}
	w.must(t, auto, &ids, accounts, 16, 1)
	if len(ids) != 4 {
		t.Fatal("missing automatic handles")
	}
	for i, id := range ids {
		p := waitScan(t, w, id, "complete")
		if p.Account != accounts[i] || p.Writes != 3 || p.AutoSlot == nil || *p.AutoSlot != i {
			t.Fatal("wrong automatic slot")
		}
	}
	// Interrupt a replacement batch. Each record may contain either the
	// previous tip or a newer committed slice of this scan.
	w.must(t, auto, &ids, accounts, 16, 1)
	w = restartWallet(t, w, 47, true)
	expectWalletError(t, w, -13, restore, 3)
	w.must(t, "walletpassphrase", nil, pass, 300)
	tip := mineBlocks(t, w, 3, 1)[2]
	for i, old := range ids {
		expectWalletError(t, w, -8, "getdualscan", old, 0)
		var id string
		w.must(t, restore, &id, i)
		p := waitScan(t, w, id, "complete")
		if p.Restored == nil || p.AutoSlot == nil || *p.AutoSlot != i || p.Account != accounts[i] || p.Shard == nil || *p.Shard != 1 || p.Tip != tip || p.Available == nil || *p.Available != 0 {
			t.Fatal("cross-account or stale restoration")
		}
		h := *p.Restored
		if (h != 16 && h != 32 && h != 47) || p.Reads != 50-h || p.Writes != (50-h+15)/16 {
			t.Fatalf("prefix %d reads %d writes %d", h, p.Reads, p.Writes)
		}
		t.Logf("forced exit, automatic slot %d resumed at %d, read %d suffix blocks", i, h, p.Reads)
	}
	expectWalletError(t, w, -8, discard, 4)
	w.must(t, discard, nil, 3)
	expectWalletError(t, w, -4, restore, 3)
	var id string
	w.must(t, restore, &id, 2)
	waitScan(t, w, id, "complete")
	w.must(t, "cleardualindex", nil)
	for i := 0; i < 4; i++ {
		expectWalletError(t, w, -4, restore, i)
	}
}
