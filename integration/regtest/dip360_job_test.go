package regtest

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"github.com/dogecoinpq/dogecoin-pq/pkg/migration"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func exerciseJob(t *testing.T, n, legacy *node, r migration.JournalRequest, key []byte, pass, from string, height int, historical bool) {
	t.Helper()
	var sends, signs atomic.Int32
	var unavailable atomic.Bool
	var transition sync.Mutex
	observe := func(ctx context.Context, ids []string) (migration.NativeLive, error) {
		transition.Lock()
		defer transition.Unlock()
		var view migration.NativeLive
		if unavailable.Load() {
			return view, errors.New("private RPC failure")
		}
		var info struct {
			Chain         string
			Blocks        int
			BestBlockHash string
		}
		var tip string
		var rows []migration.Coin
		var pool []string
		if n.call("getblockchaininfo", &info) != nil || legacy.call("getbestblockhash", &tip) != nil || tip != info.BestBlockHash ||
			n.call("getblockhash", &view.Origin, height) != nil || legacy.call("listunspent", &rows, 1, 9999999, []string{from}) != nil ||
			n.call("getrawmempool", &pool) != nil {
			return view, migration.ErrNativeDriver
		}
		view.Chain, view.Tip = info.Chain, tip
		for _, row := range rows {
			var coin json.RawMessage
			if err := n.call("gettxout", &coin, row.TxID, *row.Vout, true); err != nil {
				return view, err
			}
			if len(coin) > 0 && string(coin) != "null" {
				view.Unspent = append(view.Unspent, row)
			}
		}
		for _, id := range ids {
			a := migration.NativeActivity{TxID: id, InPool: slices.Contains(pool, id)}
			for h := height + 1; h <= info.Blocks; h++ {
				var hash string
				var block struct {
					Tx            []string
					Confirmations int64
				}
				if n.call("getblockhash", &hash, h) != nil || n.call("getblock", &block, hash) != nil {
					return view, migration.ErrNativeDriver
				}
				if slices.Contains(block.Tx, id) {
					a.Depth = block.Confirmations
				}
			}
			view.Activity = append(view.Activity, a)
		}
		return view, ctx.Err()
	}
	driver := migration.NativeDriver{Observe: observe,
		Sign: func(_ context.Context, raw string) (string, error) {
			signs.Add(1)
			var signed struct {
				Complete bool
				Hex      string
			}
			if err := legacy.call("signrawtransaction", &signed, raw); err != nil || !signed.Complete {
				return "", migration.ErrNativeDriver
			}
			return signed.Hex, nil
		},
		Submit: func(_ context.Context, raw string) (string, error) {
			sends.Add(1)
			var id string
			err := n.call("sendrawtransaction", &id, raw)
			return id, err
		}}
	legacy.must(t, "walletpassphrase", nil, pass, 180)
	crashNativeWorker(t, r, key, driver, false)
	snapshot, status, err := migration.ResumeDIP360Regtest(r, key)
	if err != nil || status.Count != 2 || !status.Anchored || !inPool(t, n, snapshot.Observations[0].TxID) {
		t.Fatal("missing admitted transaction or signed record")
	}
	if _, err := migration.SavedDIP360Progress(r, key); err != migration.ErrBatchReview {
		t.Fatal("unobserved admission appeared settled")
	}
	crashNativeWorker(t, r, key, driver, true)
	saved, err := migration.SavedDIP360Progress(r, key)
	if err != nil || !saved.Waiting || saved.Confirmed != 0 || saved.Complete || signs.Load() != 1 || sends.Load() != 1 {
		t.Fatal("missing durable evidence after monitor exit")
	}
	start := func(interval time.Duration) *migration.NativeJob {
		input := bytes.Clone(key)
		j, err := migration.StartDIP360Job(t.Context(), r, input, driver, interval)
		clear(input)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { j.Stop(); <-j.Done() })
		return j
	}
	wait := func(j *migration.NativeJob, confirmed int) {
		awaitNode(t, "background confirmation barrier", func() bool {
			s := j.Status()
			if s.Finished {
				t.Fatal("early stop", s.Err)
			}
			return !s.Running && s.Progress.Waiting && s.Progress.Confirmed == confirmed
		})
	}
	mine := func() {
		transition.Lock()
		defer transition.Unlock()
		transfer(t, n, legacy, mineBlocks(t, n, 1, 1))
	}
	first := start(0)
	wait(first, 0)
	first.Stop()
	<-first.Done()
	if !errors.Is(first.Status().Err, context.Canceled) {
		t.Fatal("cancel")
	}
	status, err = migration.JournalDIP360Regtest(r, key)
	if err != nil || status.Count != 3 {
		t.Fatal("duplicate admission record")
	}
	idle, err := migration.StartDIP360Reconciler(t.Context(), r, key, observe, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { idle.Stop(); <-idle.Done() })
	wait(idle, 0)
	idle.Stop()
	<-idle.Done()
	if s := idle.Status(); s.Err != context.Canceled || s.Progress != saved {
		t.Fatal("cancelled monitor lost admission evidence")
	}
	monitor, err := migration.StartDIP360Reconciler(t.Context(), r, key, observe, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { monitor.Stop(); <-monitor.Done() })
	wait(monitor, 0)
	mine()
	select {
	case <-monitor.Done():
	case <-time.After(20 * time.Second):
		t.Fatal("observation poll")
	}
	s1 := monitor.Status()
	after, err := migration.SavedDIP360Progress(r, key)
	if err != nil || s1.Err != nil || after != s1.Progress || after.Confirmed != 1 || after.Waiting || after.Complete || signs.Load() != 1 || sends.Load() != 1 {
		t.Fatal("monitor advanced unsigned suffix", s1)
	}
	second := start(0)
	wait(second, 1)
	unavailable.Store(true)
	second.Notify()
	select {
	case <-second.Done():
	case <-time.After(20 * time.Second):
		t.Fatal("failure did not stop worker")
	}
	if s := second.Status(); s.Err != migration.ErrNativeDriver || s.Progress.Confirmed != 1 || !s.Progress.Waiting {
		t.Fatal("lost previous successful progress", s)
	}
	unavailable.Store(false)
	third := start(0)
	wait(third, 1)
	mine()
	third.Notify()
	select {
	case <-third.Done():
	case <-time.After(20 * time.Second):
		t.Fatal("job did not settle")
	}
	legacy.must(t, "walletlock", nil)
	s := third.Status()
	if s.Err != nil || !s.Progress.Complete || s.Progress.Confirmed != 2 || signs.Load() != 2 || sends.Load() != 2 {
		t.Fatal("repeated or incomplete execution", s)
	}
	const total = 3*fixtureAmount/testCoin - 22
	hdNativeBalance(t, n, 4, total, total)
	t.Logf("DIP360 background historical_1_14_6=%t: child killed after admission, competing writers blocked, monitor killed after durable evidence, poll stopped before unsigned suffix, failure preserved progress and tip wake, two signatures and two submissions", historical)
}
