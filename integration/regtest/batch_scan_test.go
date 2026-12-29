package regtest

import (
	"os"
	"testing"
)

type scanPage struct {
	State     string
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
		{[]int{}, 1, 1}, {[]int{7, 7}, 1, 1}, {[]int{7, 8, 9}, 1, 1}, {[]int{7}, 0, 1}, {[]int{7}, 4097, 1}, {[]int{7}, 1, 16},
	} {
		expectWalletError(t, w, -8, start, bad.accounts, bad.slice, bad.shard)
	}

	var address string
	w.must(t, "getnewaddress", &address)
	var genesis []string
	w.must(t, "generatetoaddress", &genesis, 1, address, 1000000, 0)
	var block struct{ Tx []string }
	w.must(t, "getblock", &block, genesis[0], 1)
	mineBlocks(t, w, 18, 0)
	before := mineBlocks(t, w, 42, 1)[41]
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
}
