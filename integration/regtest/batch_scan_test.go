package regtest

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"
	"time"
)

type scanPage struct {
	AutoSlot  *int `json:"auto_slot"`
	Writes    int  `json:"checkpoint_writes"`
	State     string
	Restored  *int `json:"restored_height"`
	Account   int
	Shard     *int
	Height    int    `json:"checkpoint_height"`
	Reads     int    `json:"blocks_read"`
	Pages     int    `json:"shards_read"`
	Source    string `json:"index_source"`
	Tip       string `json:"bestblock"`
	Available *int64 `json:"available_koinu"`
	Confirmed *int64 `json:"confirmed_koinu"`
	Outputs   []struct {
		Txid string
		Vout int
	}
}

func waitScan(t *testing.T, n *node, id, want string) scanPage {
	t.Helper()
	var p scanPage
	awaitNode(t, "scan "+want, func() bool {
		p = scanPage{}
		n.must(t, "getdualscan", &p, id, 0)
		if p.State != "complete" && (p.Available != nil || p.Confirmed != nil || p.Outputs != nil || p.Tip != "") {
			t.Fatal("partial scan escaped")
		}
		if p.State != "running" && p.State != want {
			t.Fatalf("scan %s, expected %s", p.State, want)
		}
		return p.State == want
	})
	return p
}

func TestDualBatchCheckpoints(t *testing.T) {
	bin := os.Getenv("DOGECOIND_NATIVE_WALLET")
	if bin == "" {
		t.Skip("requires the wallet-enabled Regtest overlay")
	}
	w, pass := newSelectionWallet(t, bin, options{wallet: true, pq: true, dual: true, custody: true, hdPayments: true, multiDual: true}, false)
	const start, resume, read, cancel = "startdualbatch", "resumedualscan", "getdualscan", "canceldualscan"
	for _, bad := range []struct {
		accounts     []int
		slice, shard int
	}{
		{[]int{}, 1, 1}, {[]int{7, 7}, 1, 1}, {[]int{7, 8, 9, 8}, 1, 1}, {[]int{7, 8, 9, 10, 11}, 1, 1}, {[]int{7}, 0, 1}, {[]int{7}, 4097, 1}, {[]int{7}, 1, 16},
	} {
		expectWalletError(t, w, -8, start, bad.accounts, bad.slice, bad.shard)
	}

	var address string
	w.must(t, "getnewaddress", &address)
	var genesis []string
	w.must(t, "generatetoaddress", &genesis, 1, address, 1000000, 0)
	var block struct{ Tx []string }
	w.must(t, "getblock", &block, genesis[0], 1)
	history := append(genesis, mineBlocks(t, w, 18, 0)...)
	history = append(history, mineBlocks(t, w, 42, 1)...)
	before := history[60]
	a := paymentTarget(t, w, []int{7, 0, 257}).checked(t)
	b := paymentTarget(t, w, []int{8, 0, 258}).checked(t)
	var parent string
	w.must(t, "sendrawtransaction", &parent, signLegacy(t, w, migrationTemplate(wireID(t, block.Tx[0]), a, b)))
	blocks := mineBlocks(t, w, 3, 1)
	discover(t, w, 7, migrated, migrated)

	batch := func(slice int, shard any) []string {
		t.Helper()
		var ids []string
		w.must(t, start, &ids, []int{7, 8}, slice, shard)
		if len(ids) != 2 || ids[0] == ids[1] {
			t.Fatal("missing independent job handles")
		}
		return ids
	}
	check := func(id string, i, reads, pages int, tip string, value int64) scanPage {
		t.Helper()
		p := waitScan(t, w, id, "complete")
		if p.Account != 7+i || p.Reads != reads || p.Pages != pages || p.Tip != tip ||
			p.Available == nil || *p.Available != value || p.Confirmed == nil || *p.Confirmed != value {
			t.Fatalf("unexpected account %d result, reads=%d shards=%d", p.Account, p.Reads, p.Pages)
		}
		if value == 0 && len(p.Outputs) != 0 || value > 0 && (len(p.Outputs) != 1 || p.Outputs[0].Txid != parent || p.Outputs[0].Vout != i) {
			t.Fatal("wrong account outpoint")
		}
		return p
	}
	ids := batch(62, 1)
	for _, id := range ids {
		if p := waitScan(t, w, id, "paused"); p.Height != 62 {
			t.Fatal("wrong checkpoint")
		}
	}
	expectWalletError(t, w, -8, "startdualscan", 7)
	w.must(t, resume, nil, ids[1])
	p := check(ids[1], 1, 64, 1, blocks[2], 10*testCoin)
	if p.Shard == nil || *p.Shard != 1 || p.Source != "derived" {
		t.Fatal("cross-account page reused")
	}
	expectWalletError(t, w, -8, resume, ids[1])
	// Remove the funding block from the paused prefix. The first account
	// must discard that match, even though the other snapshot is complete.
	w.must(t, "invalidateblock", nil, blocks[0])
	w.must(t, resume, nil, ids[0])
	p = check(ids[0], 0, 62, 1, before, 0)
	if p.Shard == nil || *p.Shard != 1 || p.Source != "wallet" {
		t.Fatal("expected one authenticated page")
	}
	w.must(t, "reconsiderblock", nil, blocks[0])
	ids = batch(4096, nil)
	for i, value := range []int64{migrated, 10 * testCoin} {
		if p := check(ids[i], i, 64, 16, blocks[2], value); p.Shard != nil {
			t.Fatal("unexpected partial result")
		}
	}
	ids = batch(32, 0)
	for _, id := range ids {
		waitScan(t, w, id, "paused")
	}
	w.must(t, cancel, nil, ids[0])
	expectWalletError(t, w, -8, read, ids[0], 0)
	w.must(t, resume, nil, ids[1])
	check(ids[1], 1, 64, 1, blocks[2], 0)
	ids = batch(32, 1)
	for _, id := range ids {
		waitScan(t, w, id, "paused")
	}
	w.must(t, "walletlock", nil)
	w.must(t, "walletpassphrase", nil, pass, 300)
	for _, id := range ids {
		expectWalletError(t, w, -8, resume, id)
		expectWalletError(t, w, -8, read, id, 0)
	}
	t.Log("two accounts, one-page and full scans, independent resume, rollback, cancellation and relock passed")
	checkDurableScans(t, bin, w, pass, parent, append(history, blocks...))
}

func checkDurableScans(t *testing.T, bin string, w *node, pass, parent string, history []string) {
	t.Helper()
	const save, restore, discard = "savedualscan", "restoredualscan", "discarddualcheckpoint"
	expectWalletError(t, w, -8, restore, 2)
	expectWalletError(t, w, -4, restore, 0)
	discover(t, w, 8, 10*testCoin, 10*testCoin)
	const auto, loadAuto, eraseAuto = "startdualautoscan", "restoredualautoscan", "discarddualautoscan"
	expectWalletError(t, w, -4, loadAuto, 0)
	expectWalletError(t, w, -8, auto, []int{7, 8}, 15, 1)
	expectWalletError(t, w, -8, loadAuto, 4)
	var jobs []string
	w.must(t, auto, &jobs, []int{7, 8}, 16, 1)
	if len(jobs) != 2 {
		t.Fatal("expected two automatic scans")
	}
	for slot, id := range jobs {
		p := waitScan(t, w, id, "complete")
		if p.Writes != 4 || p.AutoSlot == nil || *p.AutoSlot != slot || p.Account != 7+slot || p.Reads != 64 || p.Tip != history[63] {
			t.Fatal("wrong automatic checkpoint schedule")
		}
	}
	expectWalletError(t, w, -4, restore, 0)
	var ids []string
	w.must(t, "startdualbatch", &ids, []int{7, 8}, 62, 1)
	for slot, id := range ids {
		if waitScan(t, w, id, "paused").Height != 62 {
			t.Fatal("expected checkpoint after funding")
		}
		expectWalletError(t, w, -8, save, id, 2)
		w.must(t, save, nil, id, slot)
	}
	expectWalletError(t, w, -8, restore, 0)
	w.must(t, "backupwallet", nil, backupName)
	source, err := os.ReadFile(filepath.Join(w.backupDir, backupName))
	if err != nil {
		t.Fatal(err)
	}
	// Change a ciphertext byte in each checkpoint in a disposable copy.
	marker := []byte("DPQ-SCAN-v1\x00")
	changed := 0
	for rest := source; ; {
		pos := bytes.Index(rest, marker)
		if pos < 0 {
			break
		}
		rest = rest[pos+len(marker):]
		if len(rest) < 13 {
			t.Fatal("short checkpoint")
		}
		rest[12] ^= 1
		changed++
	}
	if changed < 4 {
		t.Fatal("expected four sealed slots")
	}
	damaged := &node{backupDir: t.TempDir(), stopped: true}
	if err := os.WriteFile(filepath.Join(damaged.backupDir, backupName), source, 0600); err != nil {
		t.Fatal(err)
	}
	clear(source)
	opts := options{wallet: true, pq: true, dual: true, custody: true, hdPayments: true, multiDual: true, restore: w, savedBackup: true}
	r := startNode(t, bin, opts)
	transfer(t, w, r, history)
	w.must(t, "stop", nil)
	select {
	case err := <-w.done:
		w.stopped = true
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(15 * time.Second):
		t.Fatal("paused workers failed to exit")
	}
	expectWalletError(t, r, -13, loadAuto, 0)
	expectWalletError(t, r, -13, eraseAuto, 0)
	expectWalletError(t, r, -13, restore, 0)
	expectWalletError(t, r, -13, discard, 0)
	r.must(t, "walletpassphrase", nil, pass, 300)
	for _, id := range ids {
		expectWalletError(t, r, -8, "getdualscan", id, 0)
	}
	// A live coin lock after backup must override all cached matches.
	r.must(t, "lockunspent", nil, false, []map[string]any{{"txid": parent, "vout": 0}})
	for i, value := range []int64{migrated, 10 * testCoin} {
		var id string
		r.must(t, restore, &id, i)
		p := waitScan(t, r, id, "complete")
		available := value
		if i == 0 {
			available = 0
		}
		if p.Restored == nil || *p.Restored != 62 || p.Reads != 3 || p.Pages != i+1 || p.Source != "wallet" ||
			p.Shard == nil || *p.Shard != 1 || p.Account != 7+i || p.Tip != history[63] || p.Available == nil || *p.Available != available ||
			p.Confirmed == nil || *p.Confirmed != value || len(p.Outputs) != 1 || p.Outputs[0].Txid != parent || p.Outputs[0].Vout != i {
			t.Fatal("checkpoint failed to reconstruct live scoped balance")
		}
		expectWalletError(t, r, -8, save, id, i)
		r.must(t, loadAuto, &id, i)
		replayed := waitScan(t, r, id, "complete")
		if replayed.Restored == nil || *replayed.Restored != 64 || replayed.AutoSlot == nil || *replayed.AutoSlot != i ||
			replayed.Writes != 1 || replayed.Reads != 1 || replayed.Account != 7+i || replayed.Tip != history[63] ||
			replayed.Available == nil || *replayed.Available != available || replayed.Confirmed == nil || *replayed.Confirmed != value {
			t.Fatal("lost automatic slot or stale live balance")
		}
		if d := discover(t, r, 7+i, value, available); d.Source != "wallet" {
			t.Fatal("account missing after restart")
		}
	}
	t.Log("both encrypted accounts restored at height 62, one match and two suffix blocks read per job, live coin lock honored")
	r.must(t, "invalidateblock", nil, history[61])
	var id string
	r.must(t, loadAuto, &id, 0)
	autoPage := waitScan(t, r, id, "complete")
	if autoPage.Restored == nil || *autoPage.Restored != 0 || autoPage.Reads != 61 || autoPage.Writes != 4 ||
		autoPage.Confirmed == nil || *autoPage.Confirmed != 0 {
		t.Fatal("automatic checkpoint accepted stale branch")
	}
	r.must(t, eraseAuto, nil, 0)
	expectWalletError(t, r, -4, loadAuto, 0)
	t.Log("two automatic slots persisted every 16 blocks, restored across processes and rebuilt after disconnect")
	r.must(t, restore, &id, 0)
	p := waitScan(t, r, id, "complete")
	if p.Restored == nil || *p.Restored != 0 || p.Tip != history[60] || p.Reads != 61 || p.Confirmed == nil || *p.Confirmed != 0 || len(p.Outputs) != 0 {
		t.Fatal("stale checkpoint survived disconnect")
	}
	// Restore against an equal-height alternative. A different coinbase
	// destination guarantees that the old anchor cannot be reused.
	var reward string
	var alternate []string
	r.must(t, "getnewaddress", &reward)
	r.must(t, "generatetoaddress", &alternate, 3, reward, 1000000, 1)
	if len(alternate) != 3 || alternate[0] == history[61] {
		t.Fatal("expected alternate branch")
	}
	r.must(t, restore, &id, 1)
	if waitScan(t, r, id, "paused").Height != 62 {
		t.Fatal("wrong replacement prefix")
	}
	r.must(t, save, nil, id, 1)
	r.must(t, "resumedualscan", nil, id)
	p = waitScan(t, r, id, "complete")
	if p.Restored == nil || *p.Restored != 0 || p.Reads != 64 || p.Tip != alternate[2] || p.Confirmed == nil {
		t.Fatal("stale prefix accepted at equal height")
	}
	r.must(t, restore, &id, 1)
	fresh := waitScan(t, r, id, "complete")
	if fresh.Restored == nil || *fresh.Restored != 62 || fresh.Tip != p.Tip || fresh.Confirmed == nil ||
		*fresh.Confirmed != *p.Confirmed || fresh.Reads < 2 || fresh.Reads > 3 {
		t.Fatal("replacement checkpoint did not round trip")
	}
	t.Log("equal-height alternative rebuilt and re-saved at the next pause")
	r.must(t, discard, nil, 0)
	expectWalletError(t, r, -4, restore, 0)
	r.must(t, "cleardualindex", nil)
	expectWalletError(t, r, -4, restore, 1)
	expectWalletError(t, r, -4, loadAuto, 1)
	opts.restore = damaged
	broken := startNode(t, bin, opts)
	broken.must(t, "walletpassphrase", nil, pass, 300)
	expectWalletError(t, broken, -4, "restoredualbatch", [][]any{{"auto", 0, 7, 1}, {"auto", 1, 8, 1}})
	for i := 0; i < 2; i++ {
		expectWalletError(t, broken, -4, restore, i)
		expectWalletError(t, broken, -4, loadAuto, i)
	}
	t.Log("disconnected checkpoint restarted at zero, explicit erase and index clear removed slots, both corrupted copies refused")
}

func TestExpandedAccountIndexes(t *testing.T) {
	bin := os.Getenv("DOGECOIND_NATIVE_WALLET")
	if bin == "" {
		t.Skip("requires the wallet-enabled Regtest overlay")
	}
	opts := options{wallet: true, pq: true, dual: true, custody: true, hdPayments: true, multiDual: true}
	w, pass := newSelectionWallet(t, bin, opts, false)
	check := func(n *node, account int, want string) {
		t.Helper()
		if d := discover(t, n, account, 0, 0); d.Source != want {
			t.Fatalf("account %d loaded from %s, want %s", account, d.Source, want)
		}
	}
	for i := 1; i <= 8; i++ {
		check(w, i, "derived")
	}
	opts.restore = w
	restored := startNode(t, bin, opts)
	restored.must(t, "walletpassphrase", nil, pass, 300)
	for i := 1; i <= 8; i++ {
		check(restored, i, "wallet")
	}
	// Account one stays pinned. Overflow evicts two, then three, including
	// across another wallet restore. Reads must not move the write cursor.
	check(restored, 9, "derived")
	check(restored, 1, "wallet")
	check(restored, 3, "wallet")
	opts.restore = restored
	again := startNode(t, bin, opts)
	again.must(t, "walletpassphrase", nil, pass, 300)
	check(again, 9, "wallet")
	check(again, 2, "derived")
	check(again, 1, "wallet")
	check(again, 4, "wallet")
	check(again, 3, "derived")
	again.must(t, "cleardualindex", nil)
	check(again, 1, "derived")
	t.Log("eight authenticated account banks restored, overflow rotation survived restart, index clear reset the cursor")
}
