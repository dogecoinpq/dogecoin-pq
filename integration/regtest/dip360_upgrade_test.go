package regtest

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"testing"
	"time"

	"github.com/dogecoinpq/dogecoin-pq/pkg/migration"
)

func TestDIP360Upgrade(t *testing.T) {
	stock, bin := os.Getenv("DOGECOIND_WALLET"), os.Getenv("DOGECOIND_NATIVE_WALLET")
	if stock == "" || bin == "" {
		t.Skip("requires Regtest wallets")
	}
	old := os.Getenv("DOGECOIND_HISTORICAL")
	historical := old != ""
	if !historical {
		old = stock
	}
	src := startNode(t, old, options{wallet: true, historical: historical})
	var from string
	src.must(t, "getnewaddress", &from)
	pass := rand.Text()
	encryptedBackup(t, src, pass)
	legacy := startNode(t, stock, options{wallet: true, restore: src})
	opts := options{pq: true, dipVersion: 3, custody: true, wallet: true, hdPayments: true, dipDynamic: true, listen: true}
	empty := startNode(t, bin, opts)
	secret := rand.Text()
	encryptedBackup(t, empty, secret)
	opts.restore = empty
	opts.strippedRPC = true
	n := startNode(t, bin, opts)
	n.must(t, "walletpassphrase", nil, secret, 300)
	n.must(t, "initdip360hd", nil)
	opts.strippedRPC = false
	opts.restore = n
	restored := startNode(t, bin, opts)
	restored.must(t, "walletpassphrase", nil, secret, 300)
	// A different encrypted HD root must fail before legacy signing.
	opts.restore = nil
	other := startNode(t, bin, opts)
	encryptedBackup(t, other, secret)
	opts.restore = other
	wrong := startNode(t, bin, opts)
	wrong.must(t, "walletpassphrase", nil, secret, 300)
	wrong.must(t, "initdip360hd", nil)
	var blocks []string
	n.must(t, "generatetoaddress", &blocks, 3, from, 1000000, 0)
	blocks = append(blocks, mineBlocks(t, n, 16, 0)...)
	blocks = append(blocks, mineBlocks(t, n, 44, 1)...)
	transfer(t, n, legacy, blocks)
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	signs, sends := 0, 0
	var saved migration.UpgradeReceipt
	client := func(node *node) migration.UpgradeRPC {
		return func(_ context.Context, method string, dst any, args ...any) error {
			if method == "signrawtransaction" {
				signs++
			}
			if method == "sendrawtransaction" {
				if saved.TxID == "" {
					t.Fatal("submitted without receipt")
				}
				sends++
			}
			err := node.call(method, dst, args...)
			if err != nil {
				t.Log(method, err)
			}
			return err
		}
	}
	w := migration.UpgradeWallets{Legacy: client(legacy), Active: client(n), Restored: client(restored)}
	approve := func(r migration.UpgradeReview) bool { return true }
	save := func(r migration.UpgradeReceipt) error { saved = r; return nil }
	for _, backup := range []*node{n, wrong} {
		bad := w
		bad.Restored = client(backup)
		if _, err := bad.UpgradeDIP360Regtest(ctx, from, 4, testCoin, approve, save); !errors.Is(err, migration.ErrUpgradeProof) {
			t.Fatal("invalid recovery accepted or wrong rejection", err)
		}
	}
	restored.must(t, "walletlock", nil)
	if _, err := w.UpgradeDIP360Regtest(ctx, from, 4, testCoin, approve, save); !errors.Is(err, migration.ErrNativeDriver) {
		t.Fatal("locked restore", err)
	}
	restored.must(t, "walletpassphrase", nil, secret, 300)
	if _, err := w.UpgradeDIP360Regtest(ctx, from, 4, testCoin, func(migration.UpgradeReview) bool { return false }, save); err == nil || signs+sends != 0 || saved.TxID != "" {
		t.Fatal("invalid preflight touched signing or submission")
	}
	// Confirmation binds a particular tip, even when the input set survives.
	last := blocks[len(blocks)-1]
	if _, err := w.UpgradeDIP360Regtest(ctx, from, 4, testCoin, func(migration.UpgradeReview) bool {
		legacy.must(t, "invalidateblock", nil, last)
		return true
	}, save); err == nil || signs+sends != 0 {
		t.Fatal("stale approval reached signing")
	}
	legacy.must(t, "reconsiderblock", nil, last)
	awaitTip(t, legacy, last)
	// The backup predates issuance. Leave a gap wider than the discovery window.
	n.must(t, "recoverdip360hd", nil, 4, 17, 0)
	legacy.must(t, "walletpassphrase", nil, pass, 180)
	if _, err := w.UpgradeDIP360Regtest(ctx, from, 4, testCoin, approve, func(migration.UpgradeReceipt) error { return migration.ErrJournal }); err == nil || signs != 1 || sends != 0 {
		t.Fatal("failed persistence reached relay")
	}
	signs = 0
	// Core accepts the transaction, but the client loses the response.
	// The saved ID is sufficient to reconcile without another broadcast.
	active := w.Active
	w.Active = func(ctx context.Context, method string, dst any, args ...any) error {
		if err := active(ctx, method, dst, args...); err != nil {
			return err
		}
		if method == "sendrawtransaction" {
			return context.DeadlineExceeded
		}
		return nil
	}
	const want = 3*fixtureAmount - testCoin
	reviews := 0
	var dest hdNativeRecipient
	receipt, err := w.UpgradeDIP360Regtest(ctx, from, 4, testCoin, func(r migration.UpgradeReview) bool {
		reviews++
		if r.Index < 17 || r.Account != 4 || r.Source != from || len(r.Inputs) != 3 || r.Transfer != want || r.Fee != testCoin {
			t.Fatal("incorrect review")
		}
		dest = hdNative(t, n, 3, 4, 0, int(r.Index))
		if dest.Address != r.Destination {
			t.Fatal("wrong destination")
		}
		return true
	}, save)
	legacy.must(t, "walletlock", nil)
	if !errors.Is(err, migration.ErrUpgradeUncertain) || receipt != saved || signs != 1 || sends != 1 || reviews != 1 || !inPool(t, n, receipt.TxID) {
		t.Fatal("single approval failed", err, reviews, signs, sends)
	}
	var raw struct {
		Vout []struct{ N int }
		Vin  []struct{ TxID string }
	}
	n.must(t, "getrawtransaction", &raw, receipt.TxID, 1)
	if len(raw.Vin) != 3 || len(raw.Vout) != 1 {
		t.Fatal("expected a single output with no legacy change")
	}
	block := mineBlocks(t, n, 1, 1)[0]
	hdNativeBalance(t, n, 4, want/testCoin, want/testCoin)
	n.must(t, "invalidateblock", nil, block)
	hdNativeBalance(t, n, 4, 0, 0)
	n.must(t, "reconsiderblock", nil, block)
	transfer(t, n, legacy, []string{block})
	// A second, read-only wallet session continues after the old wallet locks.
	read := func(ctx context.Context, method string, dst any, args ...any) error {
		switch method {
		case "getblockchaininfo", "validateaddress", "listunspent":
			return legacy.call(method, dst, args...)
		}
		t.Fatalf("monitor called %s", method)
		return migration.ErrNativeDriver
	}
	changes := 0
	watch, stop := context.WithCancel(ctx)
	defer stop()
	err = migration.WatchLegacyDIP360Regtest(watch, read, from, time.Second, func(s migration.LegacySnapshot) error {
		changes++
		switch changes {
		case 1:
			if len(s.Inputs) != 0 {
				t.Fatal("old balance remained")
			}
			var late []string
			n.must(t, "generatetoaddress", &late, 1, from, 1000000, 1)
			late = append(late, mineBlocks(t, n, 61, 1)...)
			transfer(t, n, legacy, late)
			block = late[len(late)-1]
		case 2:
			if s.Tip != block || len(s.Inputs) != 1 || s.Inputs[0].Address != from {
				t.Fatal("missing new legacy deposit")
			}
			stop()
		}
		return nil
	})
	if !errors.Is(err, context.Canceled) || changes != 2 || signs != 1 || sends != 1 {
		t.Fatal("monitor", err, changes)
	}
	exerciseUpgradeCLI(t, ctx, legacy, n, restored, from, pass)
	restored.must(t, "addnode", nil, n.peer, "onetry")
	awaitTip(t, restored, block)
	hdNativeBalance(t, restored, 4, want/testCoin, want/testCoin)
	next := hdNative(t, n, 3, 5, 0, 0)
	rows := [][]any{{next.Address, next.ID, want - testCoin}}
	var plan nativePlan
	restored.must(t, "plandip360payment", &plan, 4, rows, testCoin)
	var sent string
	restored.must(t, "senddip360hdpayment", &sent, 4, rows, testCoin, plan.ID)
	awaitNode(t, "restored upgrade spend", func() bool { return inPool(t, n, sent) })
	checkNativeWire(t, restored, sent, receipt.TxID, dest.program(t, 3), next.program(t, 3), uint64(want))
	awaitTip(t, restored, mineBlocks(t, n, 1, 1)[0])
	hdNativeBalance(t, n, 5, want/testCoin-1, want/testCoin-1)
	t.Logf("DIP360 upgrade historical_1_14_6=%t: 3 inputs, 1 output, no legacy change, independent restore beyond gap, reorg, locked legacy monitoring and recovered spend", historical)
}

// Run both shipped wallet-pipe commands against disposable Core processes.
// No diagnostics, credentials, addresses or raw transactions enter test logs.
func exerciseUpgradeCLI(t *testing.T, ctx context.Context, old, active, backup *node, from, pass string) {
	cli := buildWalletCLI(t)
	endpoint := func(n *node) any {
		u, err := url.Parse(n.url)
		if err != nil {
			t.Fatal("test endpoint")
		}
		port, err := strconv.Atoi(u.Port())
		if err != nil {
			t.Fatal("test port")
		}
		return map[string]any{"port": port, "user": "regtest", "password": n.auth}
	}
	run := func(name string, session map[string]any, dir string, accept bool) {
		t.Helper()
		args := []string{name}
		if dir != "" {
			args = append(args, "-dir", dir)
		}
		cmd := exec.CommandContext(ctx, string(cli), args...)
		cmd.Env = []string{"GOMAXPROCS=2"}
		in, err := cmd.StdinPipe()
		if err != nil {
			t.Fatal("input")
		}
		out, err := cmd.StdoutPipe()
		if err != nil {
			t.Fatal("output")
		}
		var diag bytes.Buffer
		cmd.Stderr = &diag
		if err = cmd.Start(); err != nil {
			t.Fatal("wallet CLI startup")
		}
		defer in.Close()
		if json.NewEncoder(in).Encode(session) != nil {
			t.Fatal("wallet session")
		}
		sc := bufio.NewScanner(out)
		read := func(dst any) {
			if !sc.Scan() || json.Unmarshal(sc.Bytes(), dst) != nil {
				t.Fatal("missing wallet response")
			}
			for _, n := range []*node{old, active, backup} {
				if bytes.Contains(sc.Bytes(), []byte(n.auth)) {
					t.Fatal("session data in wallet response")
				}
			}
		}
		if dir == "" {
			var view migration.LegacySnapshot
			read(&view)
			if len(view.Inputs) != 1 || view.Inputs[0].Address != from {
				t.Fatal("CLI legacy monitor")
			}
			if cmd.Process.Signal(os.Interrupt) != nil {
				t.Fatal("stop monitor")
			}
			if cmd.Wait() != nil || diag.Len() != 0 {
				t.Fatal("unclean monitor shutdown")
			}
			return
		}
		var review migration.UpgradeReview
		read(&review)
		if review.Source != from || review.Account != 7 || len(review.Inputs) != 1 || review.Fee != testCoin || review.Transfer != review.Inputs[0].Value-testCoin {
			t.Fatal("CLI preview")
		}
		confirm := review.PlanID
		if !accept {
			confirm = "declined"
		}
		if _, err = in.Write([]byte(confirm + "\n")); err != nil {
			t.Fatal("confirm")
		}
		in.Close()
		path := filepath.Join(dir, "upgrade-attempt.json")
		if !accept {
			if sc.Scan() || cmd.Wait() == nil {
				t.Fatal("approved wrong plan")
			}
			if _, err := os.Stat(path); !os.IsNotExist(err) {
				t.Fatal("receipt for refusal")
			}
			return
		}
		var receipt, saved migration.UpgradeReceipt
		read(&receipt)
		if sc.Scan() || cmd.Wait() != nil || diag.Len() != 0 || receipt.PlanID != review.PlanID || !inPool(t, active, receipt.TxID) {
			t.Fatal("CLI relay")
		}
		b, err := os.ReadFile(path)
		st, e := os.Stat(path)
		if err != nil || e != nil || st.Mode().Perm() != 0600 || json.Unmarshal(b, &saved) != nil || saved != receipt {
			t.Fatal("CLI receipt")
		}
		var wire struct{ Vin, Vout []json.RawMessage }
		active.must(t, "getrawtransaction", &wire, saved.TxID, 1)
		if len(wire.Vin) != 1 || len(wire.Vout) != 1 {
			t.Fatal("CLI full sweep")
		}
	}
	cfg := map[string]any{"source": from, "legacy": endpoint(old)}
	run("watch-legacy-regtest", cfg, "", false)
	cfg["active"], cfg["restored"], cfg["account"], cfg["feeKoinu"] = endpoint(active), endpoint(backup), 7, testCoin
	dir := t.TempDir()
	if os.Chmod(dir, 0700) != nil {
		t.Fatal("private receipt directory")
	}
	run("upgrade-regtest", cfg, dir, false)
	old.must(t, "walletpassphrase", nil, pass, 120)
	run("upgrade-regtest", cfg, dir, true)
	old.must(t, "walletlock", nil)
}
