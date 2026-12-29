package regtest

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"strconv"
	"testing"

	"github.com/dogecoinpq/dogecoin-pq/pkg/migration"
)

func TestSequentialWalletBatches(t *testing.T) {
	bin := os.Getenv("DOGECOIND_WALLET")
	if bin == "" {
		t.Skip("requires disposable wallet-enabled Core")
	}
	n := startNode(t, bin, options{wallet: true})
	cli := buildWalletCLI(t)
	var source string
	n.must(t, "getnewaddress", &source)
	var funds []string
	n.must(t, "generatetoaddress", &funds, 2, source, 1000000, 0)
	if len(funds) != 2 {
		t.Fatal("missing funding")
	}
	mineBlocks(t, n, 17, 0)
	mineBlocks(t, n, 43, 1)
	var inv migration.Inventory
	inv.Chain = "regtest"
	fresh := func() []migration.Coin {
		var rows []migration.Coin
		n.must(t, "listunspent", &rows, 1, 9999999, []string{source})
		return rows
	}
	inv.Unspent = fresh()
	if len(inv.Unspent) != 2 {
		t.Fatal("expected two mature wallet inputs")
	}
	for range 2 {
		script, _ := prepareDual(t)
		var change string
		n.must(t, "getrawchangeaddress", &change)
		inv.Targets = append(inv.Targets, migration.Target{Dual: hex.EncodeToString(script), Change: change, Keep: 10 * testCoin})
	}
	p, err := migration.PlanRegtest(inv, 1, testCoin)
	if err != nil || len(p.Batches) != 2 {
		t.Fatal("expected two batches")
	}
	c := migration.Checkpoint{Inventory: inv, Fee: testCoin, BatchSize: 1}
	for _, b := range p.Batches {
		in := b.Inputs[0]
		yes, pool, was, depth := true, false, false, int64(0)
		c.Observations = append(c.Observations, migration.Observation{Inputs: []migration.InputCheck{{TxID: in.TxID, Vout: &in.Vout, Available: &yes}}, InPool: &pool, WasConfirmed: &was, Confirmations: &depth})
	}
	review := func(i int, ok bool) migration.Batch {
		t.Helper()
		data, err := json.Marshal(migration.BatchRequest{Checkpoint: c, Unspent: fresh()})
		if err != nil {
			t.Fatal(err)
		}
		var result migration.Batch
		var dst any
		if ok {
			dst = &result
		}
		cli.call(t, data, dst, "batch-regtest", "-expect", p.Digest, "-index", strconv.Itoa(i))
		if ok && result.Unsigned != p.Batches[i].Unsigned {
			t.Fatal("batch changed on resume")
		}
		return result
	}
	dir, anchor, dest := t.TempDir(), t.TempDir(), t.TempDir()
	for _, path := range []string{dir, anchor, dest} {
		if os.Chmod(path, 0700) != nil {
			t.Fatal("private directory")
		}
	}
	key := make([]byte, 32)
	rand.Read(key)
	defer clear(key)
	seq := 0
	save := func(done bool) {
		t.Helper()
		seq++
		data, err := json.Marshal(c)
		if err != nil {
			t.Fatal(err)
		}
		report := cli.checkpoint(t, key, data, p.Digest, dir, anchor, dest, seq)
		if report.AllConfirmed != done || len(report.Batches) != 2 {
			t.Fatal("incorrect progress")
		}
		restored, err := os.ReadFile(filepath.Join(dest, "restored-"+strconv.Itoa(seq)+".local.json"))
		c = migration.Checkpoint{}
		if err != nil || !bytes.Equal(restored, data) || json.Unmarshal(restored, &c) != nil {
			t.Fatal("lost batch state")
		}
	}
	review(1, false)
	for i := range p.Batches {
		batch := review(i, true)
		o := &c.Observations[i]
		o.SignedHex = signLegacy(t, n, batch.Unsigned)
		n.must(t, "sendrawtransaction", &o.TxID, o.SignedHex)
		*o.InPool = inPool(t, n, o.TxID)
		if !*o.InPool {
			t.Fatal("submitted batch absent")
		}
		*o.Inputs[0].Available = false
		save(false)
		review(i, false)
		if i == 0 {
			review(1, false)
		}
		mined := mineBlocks(t, n, 1, 1)[0]
		for j := 0; j <= i; j++ {
			obs := &c.Observations[j]
			var tx struct{ Confirmations int64 }
			n.must(t, "gettransaction", &tx, obs.TxID)
			if tx.Confirmations < 1 {
				t.Fatal("missing confirmation")
			}
			*obs.WasConfirmed = *obs.Confirmations > 0
			*obs.Confirmations = tx.Confirmations
			*obs.InPool = inPool(t, n, obs.TxID)
		}
		dual, err := hex.DecodeString(batch.Dual)
		if err != nil {
			t.Fatal(err)
		}
		checkCoin(t, n, c.Observations[i].TxID, 0, dual, batch.Transfer/testCoin)
		checkCoin(t, n, c.Observations[i].TxID, 1, ownedScript(t, n, batch.Change), 10)
		save(i == 1)
		// Carry the confirmation flag into the next observation.
		*c.Observations[i].WasConfirmed = true
		if i == 0 {
			// A previously confirmed batch must be reconciled again after a disconnect.
			n.must(t, "invalidateblock", nil, mined)
			first := &c.Observations[0]
			var live struct{ Confirmations int64 }
			n.must(t, "gettransaction", &live, first.TxID)
			if live.Confirmations != 0 || !inPool(t, n, first.TxID) {
				t.Fatal("expected disconnected spend back in pool")
			}
			*first.Confirmations = 0
			*first.InPool = true
			save(false)
			review(0, false)
			review(1, false)
			n.must(t, "reconsiderblock", nil, mined)
			first = &c.Observations[0]
			n.must(t, "gettransaction", &live, first.TxID)
			if live.Confirmations != 1 || inPool(t, n, first.TxID) {
				t.Fatal("batch did not reconfirm")
			}
			*first.Confirmations = live.Confirmations
			*first.InPool = false
			save(false)
			next := p.Batches[1].Inputs[0]
			lock := []map[string]any{{"txid": next.TxID, "vout": next.Vout}}
			n.must(t, "lockunspent", nil, false, lock)
			review(1, false)
			n.must(t, "lockunspent", nil, true, lock)
			review(1, true)
			t.Log("lost confirmation blocked advancement and replay, locked suffix refused after reconfirmation")
		}
	}
	review(0, false)
	review(1, false)
	t.Log("two wallet batches confirmed independently across six journal reopens; early and repeated previews refused")
}
