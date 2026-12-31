package migration

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

func sweepDir(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	if os.Chmod(dir, 0700) != nil {
		t.Fatal("directory")
	}
	return dir
}

func TestWalletFeePolicy(t *testing.T) {
	for _, tc := range []struct {
		smart, pool string
		want        int64
		fallback    bool
	}{
		{"-1", "0.00000000", 1000000, true}, {"-1.0", "0.0", 1000000, true}, {"-1.0", "0.01234567", 1234567, true},
		{"0.03", "0.02", 3000000, false}, {"0.00000001", "0", 1000000, false},
		{"0.123456789", "0", 0, false}, {"null", "0", 0, false}, {"0", "0", 0, false}, {"-2", "0", 0, false}, {"10.1", "0", 0, false}, {"1", "-1", 0, false},
	} {
		rpc := func(_ context.Context, method string, out any, args ...any) error {
			var data string
			switch method {
			case "getnetworkinfo":
				data = "{\"relayfee\":0.01}"
			case "getmempoolinfo":
				data = "{\"mempoolminfee\":" + tc.pool + "}"
			case "estimatesmartfee":
				if len(args) != 1 || args[0] != 6 {
					t.Fatal("target")
				}
				data = "{\"feerate\":" + tc.smart + "}"
			default:
				t.Fatal(method)
			}
			return json.Unmarshal([]byte(data), out)
		}
		rate, fallback, err := walletRate(context.Background(), rpc)
		if (tc.want == 0) != (err != nil) || rate != tc.want || fallback != tc.fallback {
			t.Fatal(tc, rate, fallback, err)
		}
	}
	rows := nativeFixture(t, 256).Unspent
	inputs, err := nativeInputs(rows)
	if err != nil {
		t.Fatal(err)
	}
	view := LegacySnapshot{Inputs: inputs}
	const fee = (1000001*(53+181*8) + 999) / 1000
	groups, err := walletGroups(view, 1000001, 32*fee)
	if err != nil || len(groups) != 32 || groups[0].Fee != fee {
		t.Fatal("bound", err)
	}
	if _, err = walletGroups(view, 1000001, 32*fee-1); err == nil {
		t.Fatal("aggregate ceiling")
	}
	if _, err = walletGroups(view, 1000001, 32*100000000+1); err == nil {
		t.Fatal("maximum aggregate fee")
	}
	if _, err = walletGroups(LegacySnapshot{Inputs: inputs[:8]}, 100000000, 2*100000000); err == nil {
		t.Fatal("maximum transaction fee")
	}
	inputs[0].Address = "other"
	if _, err = walletGroups(view, 1000001, 100000000); err == nil {
		t.Fatal("too many groups")
	}
	inputs[0].Value = 1000000
	if _, err = walletGroups(LegacySnapshot{Inputs: inputs[:2]}, 1000001, 100000000); err == nil {
		t.Fatal("dust")
	}
	inputs[0].Value = maxNativeValue
	if _, err = walletGroups(LegacySnapshot{Inputs: inputs[:2]}, 1000001, 100000000); err == nil {
		t.Fatal("total overflow")
	}
}

func sweepFixture(t *testing.T, fault string) *upgradeFixture {
	t.Helper()
	f := newUpgradeFixture(t, fault)
	rpc := f.wallets.Active
	estimates := 0
	f.wallets.Active = func(ctx context.Context, method string, dst any, args ...any) error {
		switch method {
		case "getmempoolinfo":
			return json.Unmarshal([]byte("{\"mempoolminfee\":0}"), dst)
		case "estimatesmartfee":
			estimates++
			if fault == "rise" && estimates > 1 {
				return json.Unmarshal([]byte("{\"feerate\":1}"), dst)
			}
			return json.Unmarshal([]byte("{\"feerate\":-1}"), dst)
		}
		return rpc(ctx, method, dst, args...)
	}
	return f
}

func TestWalletRefusals(t *testing.T) {
	for _, fault := range []string{"corrupt", "same", "gap", "foreign", "rise", "declined", "during-sign", "duplicate", "injected", "public", "cap", "fee-error"} {
		t.Run(fault, func(t *testing.T) {
			f := sweepFixture(t, fault)
			dir := sweepDir(t)
			var key [32]byte
			rand.Read(key[:])
			var cap int64 = 1000000
			if fault == "cap" {
				cap = 1
			}
			if fault == "fee-error" {
				rpc := f.wallets.Active
				f.wallets.Active = func(c context.Context, m string, d any, a ...any) error {
					if m == "estimatesmartfee" {
						return errors.New("private diagnostics")
					}
					return rpc(c, m, d, a...)
				}
			}
			legacy := f.wallets.Legacy
			reads := 0
			f.wallets.Legacy = func(c context.Context, m string, d any, a ...any) error {
				if fault == "public" {
					if m != "getblockchaininfo" {
						t.Fatal("non-Regtest wallet used")
					}
					return json.Unmarshal([]byte("{\"chain\":\"main\"}"), d)
				}
				if err := legacy(c, m, d, a...); err != nil {
					return err
				}
				if m == "listunspent" {
					reads++
					if fault == "duplicate" || fault == "injected" && reads > 1 {
						rows := d.(*[]Coin)
						extra := (*rows)[0]
						if fault == "injected" {
							v := uint32(8)
							extra.Vout = &v
						}
						*rows = append(*rows, extra)
					}
				}
				return nil
			}
			_, err := f.wallets.UpgradeWalletOnce(context.Background(), dir, key, 0, cap, func(r WalletReview) bool { return fault != "declined" })
			if err == nil || strings.Contains(err.Error(), "private") || f.sends.Load() != 0 || f.signs.Load() != 0 && fault != "corrupt" && fault != "during-sign" {
				t.Fatal("unsafe failure", err)
			}
			if _, err = os.Stat(filepath.Join(dir, walletFile)); !os.IsNotExist(err) {
				t.Fatal("saved bad attempt")
			}
		})
	}
}

func TestWalletPrivateResume(t *testing.T) {
	f := sweepFixture(t, "ok")
	dir := sweepDir(t)
	var key [32]byte
	rand.Read(key[:])
	ctx := context.Background()
	attempt, err := f.wallets.UpgradeWalletOnce(ctx, dir, key, 0, 1000000, func(r WalletReview) bool {
		if !sameID(r.digest(), r.PlanID) || !r.Fallback || r.Fee != 234000 {
			t.Fatal("wrong plan")
		}
		r.Batches[0].Inputs[0].Value++
		if sameID(r.digest(), r.PlanID) {
			t.Fatal("unbound approval")
		}
		r.Batches[0].Destination = ""
		_, e := f.wallets.UpgradeWalletOnce(ctx, dir, key, 0, 1000000, func(WalletReview) bool { return true })
		if !errors.Is(e, ErrNativeBusy) {
			t.Fatal("writer lock", e)
		}
		return true
	})
	if err != nil || len(attempt.TxIDs) != 1 || f.sends.Load() != 1 {
		t.Fatal("upgrade", err)
	}
	wrong := key
	wrong[0] ^= 1
	if _, err = ReadWalletAttempt(dir, wrong, attempt.PlanID); err == nil {
		t.Fatal("accepted wrong key")
	}
	if _, err = ReadWalletAttempt(dir, key, strings.Repeat("00", 32)); err == nil {
		t.Fatal("accepted wrong plan")
	}
	monitor := func(notify func(WalletUpdate) error) error {
		c, stop := context.WithCancel(ctx)
		defer stop()
		return WatchWalletRegtest(c, f.wallets.Legacy, dir, key, attempt.PlanID, time.Second, func(u WalletUpdate) error { stop(); return notify(u) })
	}
	if err = monitor(func(u WalletUpdate) error {
		if len(u.Current.Inputs) != 1 {
			t.Fatal("empty")
		}
		u.Current.Inputs[0].Value = 0
		return nil
	}); !errors.Is(err, context.Canceled) {
		t.Fatal("monitor", err)
	}
	f.stale.Store(true)
	check := func(u WalletUpdate) error {
		if sameID(u.Previous.Tip, u.Current.Tip) || !sameUpgradeInputs(u.Previous.Inputs, u.Current.Inputs) || !slices.Equal(attempt.TxIDs, u.Attempt.TxIDs) {
			t.Fatal("delivery lost")
		}
		return ErrCheckpoint
	}
	for range 2 {
		if !errors.Is(monitor(check), ErrCheckpoint) {
			t.Fatal("lost retry")
		}
	}
	ciphertext, e := os.ReadFile(filepath.Join(dir, walletFile))
	if e != nil {
		t.Fatal(e)
	}
	cipher, aad, e := walletCipher(key, attempt.PlanID, watchFile)
	if e != nil {
		t.Fatal(e)
	}
	if _, err = cipher.Open(nil, nil, ciphertext, aad); err == nil {
		t.Fatal("file role substitution")
	}
	if _, err = ReadWalletAttempt(dir, key, strings.ToUpper(attempt.PlanID)); err != nil {
		t.Fatal("case alias")
	}
	for _, name := range []string{watchFile, walletFile} {
		path := filepath.Join(dir, name)
		st, e := os.Stat(path)
		data, err := os.ReadFile(path)
		if e != nil || err != nil || st.Mode().Perm() != 0600 || len(data) < 32 || bytes.Contains(data, []byte(f.source)) || bytes.Contains(data, []byte(attempt.PlanID)) {
			t.Fatal("private storage")
		}
		data[0] ^= 1
		if os.WriteFile(path, data, 0600) != nil {
			t.Fatal("test write")
		}
		if name == watchFile {
			if monitor(func(WalletUpdate) error { t.Fatal("bad checkpoint"); return nil }) == nil {
				t.Fatal("tamper")
			}
		} else if _, err = ReadWalletAttempt(dir, key, attempt.PlanID); err == nil {
			t.Fatal("tamper")
		}
	}
}

func TestWalletDirectoryConflict(t *testing.T) {
	var key [32]byte
	rand.Read(key[:])
	for _, name := range []string{watchFile, walletFile, "upgrade-attempt.json"} {
		dir := sweepDir(t)
		if os.WriteFile(filepath.Join(dir, name), []byte("occupied"), 0600) != nil {
			t.Fatal("fixture")
		}
		_, err := (UpgradeWallets{}).UpgradeWalletOnce(context.Background(), dir, key, 0, 1, func(WalletReview) bool { return true })
		if !errors.Is(err, ErrCheckpoint) {
			t.Fatal("directory collision", err)
		}
	}
}
