package regtest

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"testing"

	"github.com/dogecoinpq/dogecoin-pq/pkg/migration"
)

// Simulate a dropped reply AFTER admission, and cancellation AFTER signing.
// All signatures, chain reads, encryption and broadcasts use real implementations.
func exerciseDriver(t *testing.T, n, legacy *node, r migration.JournalRequest, key []byte, pass string, origin func() string, fresh func() []migration.Coin, height int, historical bool) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	var signs, sends int
	driver := migration.NativeDriver{
		Observe: func(_ context.Context, ids []string) (migration.NativeLive, error) {
			live := migration.NativeLive{Origin: origin()}
			var info struct {
				Chain         string
				Blocks        int
				BestBlockHash string
			}
			n.must(t, "getblockchaininfo", &info)
			live.Chain, live.Tip = info.Chain, info.BestBlockHash
			for _, row := range fresh() {
				var coin json.RawMessage
				n.must(t, "gettxout", &coin, row.TxID, *row.Vout, true)
				if len(coin) > 0 && string(coin) != "null" {
					live.Unspent = append(live.Unspent, row)
				}
			}
			for _, id := range ids {
				a := migration.NativeActivity{TxID: id, InPool: inPool(t, n, id)}
				for h := height + 1; h <= info.Blocks; h++ {
					var hash string
					var b struct {
						Tx            []string
						Confirmations int64
					}
					n.must(t, "getblockhash", &hash, h)
					n.must(t, "getblock", &b, hash)
					if slices.Contains(b.Tx, id) {
						a.Depth = b.Confirmations
					}
				}
				live.Activity = append(live.Activity, a)
			}
			var tip string
			n.must(t, "getbestblockhash", &tip)
			if live.Tip != tip {
				t.Fatal("inconsistent snapshot")
			}
			return live, nil
		},
		Sign: func(_ context.Context, raw string) (string, error) {
			signs++
			legacy.must(t, "walletpassphrase", nil, pass, 90)
			signed := signLegacy(t, legacy, raw)
			legacy.must(t, "walletlock", nil)
			if signs == 3 {
				cancel()
			}
			return signed, nil
		},
		Submit: func(_ context.Context, raw string) (string, error) {
			c, _, err := migration.ResumeDIP360Regtest(r, key)
			if err != nil || c.Observations[sends].SignedHex != raw {
				t.Fatal("relay before durable signature")
			}
			sends++
			var id string
			n.must(t, "sendrawtransaction", &id, raw)
			if sends == 1 {
				return "", errors.New("lost reply")
			}
			if sends == 2 {
				return "wrong acknowledgement", nil
			}
			return id, nil
		},
	}
	run := func(want error) migration.NativeProgress {
		t.Helper()
		got, err := migration.ExecuteDIP360Regtest(ctx, r, key, driver)
		if !errors.Is(err, want) {
			t.Fatalf("driver: %v, want %v", err, want)
		}
		return got
	}
	mine := func() string {
		b := mineBlocks(t, n, 1, 1)[0]
		transfer(t, n, legacy, []string{b})
		return b
	}
	if p := run(nil); !p.Waiting || p.Confirmed != 0 || signs != 1 || sends != 1 {
		t.Fatal("lost acknowledgement did not reconcile")
	}
	_, before, err := migration.ResumeDIP360Regtest(r, key)
	if err != nil {
		t.Fatal(err)
	}
	check := func(want error) migration.NativeProgress {
		t.Helper()
		got, err := migration.ReconcileDIP360Regtest(ctx, r, key, driver.Observe)
		if !errors.Is(err, want) {
			t.Fatal("reconciliation", err)
		}
		return got
	}
	if !check(nil).Waiting {
		t.Fatal("expected mempool evidence")
	}
	_, after, err := migration.ResumeDIP360Regtest(r, key)
	if err != nil || after.Count != before.Count {
		t.Fatal("duplicate evidence appended")
	}
	for i := 0; i < 2; i++ {
		if !run(nil).Waiting || sends != 1 || signs != 1 {
			t.Fatal("duplicate after lost reply")
		}
	}
	first := mine()
	if p := check(nil); p.Waiting || p.Confirmed != 1 || signs != 1 || sends != 1 {
		t.Fatal("observation signed the suffix")
	}
	run(migration.ErrSubmissionUnknown)
	if p := check(nil); !p.Waiting || p.Confirmed != 1 || sends != 2 {
		t.Fatal("next group not submitted")
	}
	n.must(t, "invalidateblock", nil, first)
	legacy.must(t, "invalidateblock", nil, first)
	check(migration.ErrBatchReview)
	if _, err := migration.SavedDIP360Progress(r, key); err != migration.ErrBatchReview {
		t.Fatal("missing durable review barrier")
	}
	run(migration.ErrBatchReview)
	n.must(t, "reconsiderblock", nil, first)
	legacy.must(t, "reconsiderblock", nil, first)
	if !run(nil).Waiting || sends != 2 {
		t.Fatal("replayed after reorg")
	}
	mine()
	run(migration.ErrSubmissionUnknown)
	ctx = context.Background()
	check(migration.ErrBatchReview)
	if _, err := migration.SavedDIP360Progress(r, key); err != migration.ErrBatchReview {
		t.Fatal("missing durable review barrier")
	}
	run(migration.ErrBatchReview)
	if signs != 3 || sends != 2 {
		t.Fatal("blind replay")
	}
	c, _, err := migration.ResumeDIP360Regtest(r, key)
	if err != nil {
		t.Fatal(err)
	}
	// An independent operator reconciles and submits the exact saved bytes.
	n.must(t, "sendrawtransaction", nil, c.Observations[2].SignedHex)
	mine()
	for i := 0; i < 2; i++ {
		if p := run(nil); !p.Complete || p.Confirmed != 3 || sends != 2 || signs != 3 {
			t.Fatal("completion replay")
		}
	}
	const total = 3*fixtureAmount/testCoin - 33
	hdNativeBalance(t, n, 4, total, total)
	t.Logf("DIP360 executor historical_1_14_6=%t: 3 signed groups, lost reply resolved automatically, wrong acknowledgement stopped, reorg and unseen signature required review, no replay", historical)
}
