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
	const batch = "restoredualbatch"
	records := [][]any{{"auto", 3, 4, 1}, {"auto", 0, 9, 1}, {"auto", 2, 17, 1}, {"auto", 1, 7, 1}}
	expectWalletError(t, w, -13, batch, records)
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
	for _, bad := range [][][]any{
		{}, {{"auto", 0, 9}}, {{"unknown", 0, 9, 1}}, {{"auto", 4, 9, 1}},
		{{"manual", 2, 9, 1}}, {{"auto", 0, 9, 16}}, {records[0], records[0]},
		{records[0], {"auto", 3, 9, 1}}, {records[0], {"auto", 0, 4, 1}},
		append(records[:4:4], records[0]),
	} {
		expectWalletError(t, w, -8, batch, bad)
	}
	w.must(t, batch, &ids, records)
	if len(ids) != 4 {
		t.Fatal("expected four restored jobs")
	}
	for i, id := range ids {
		p := waitScan(t, w, id, "complete")
		if p.Restored == nil || *p.Restored != 50 || p.Reads != 0 || p.AutoSlot == nil || *p.AutoSlot != records[i][1] || p.Account != records[i][2] || p.Tip != tip {
			t.Fatal("restored wrong automatic record")
		}
	}
	// A bad last record cannot replace earlier handles or launch the valid prefix.
	for _, last := range [][]any{{"manual", 0, 2, 1}, {"auto", 1, 3, 1}, {"auto", 1, 7, nil}, {"auto", 1, 7, 0}} {
		expectWalletError(t, w, -4, batch, [][]any{records[0], last})
		waitScan(t, w, ids[0], "complete")
	}
	w.must(t, "startdualbatch", &ids, []int{21, 22}, 16, 2)
	for i, id := range ids {
		waitScan(t, w, id, "paused")
		w.must(t, "savedualscan", nil, id, i)
		w.must(t, "canceldualscan", nil, id)
	}
	mixed := [][]any{{"manual", 0, 21, 2}, records[1], {"manual", 1, 22, 2}, records[3]}
	awaitNode(t, "cancelled workers to exit", func() bool {
		err := w.call(batch, &ids, mixed)
		if e, ok := err.(*rpcError); ok && e.Code == -8 {
			return false
		}
		if err != nil {
			t.Fatal(err)
		}
		return true
	})
	if len(ids) != 4 {
		t.Fatal("expected mixed restore")
	}
	for i, id := range ids {
		if i%2 == 0 {
			for _, h := range []int{32, 48} {
				if waitScan(t, w, id, "paused").Height != h {
					t.Fatal("lost manual slice size")
				}
				w.must(t, "resumedualscan", nil, id)
			}
		}
		p := waitScan(t, w, id, "complete")
		if p.Account != mixed[i][2] || p.Shard == nil || *p.Shard != mixed[i][3] || p.Restored == nil || p.Tip != tip ||
			(i%2 == 0 && (p.AutoSlot != nil || *p.Restored != 16 || p.Reads != 34)) ||
			(i%2 != 0 && (p.AutoSlot == nil || *p.AutoSlot != mixed[i][1] || *p.Restored != 50 || p.Reads != 0)) {
			t.Fatal("mixed checkpoint scope changed")
		}
	}
	t.Log("four reordered slots and mixed manual/automatic restores passed, invalid suffix preserved prior handles")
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
