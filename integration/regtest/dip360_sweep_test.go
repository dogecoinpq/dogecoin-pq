package regtest

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"net/url"
	"os"
	"os/exec"
	"slices"
	"strconv"
	"testing"
	"time"

	"github.com/dogecoinpq/dogecoin-pq/pkg/migration"
)

func startSweepWallets(t *testing.T) (*node, *node, *node, string, string, string, bool) {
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
	var a, b string
	src.must(t, "getnewaddress", &a)
	src.must(t, "getnewaddress", &b)
	pass := rand.Text()
	encryptedBackup(t, src, pass)
	legacy := startNode(t, stock, options{wallet: true, restore: src})
	opts := options{pq: true, dipVersion: 3, custody: true, wallet: true, hdPayments: true, dipDynamic: true}
	seed := startNode(t, bin, opts)
	secret := rand.Text()
	encryptedBackup(t, seed, secret)
	opts.restore = seed
	opts.strippedRPC = true
	n := startNode(t, bin, opts)
	n.must(t, "walletpassphrase", nil, secret, 300)
	n.must(t, "initdip360hd", nil)
	opts.restore = n
	opts.strippedRPC = false
	backup := startNode(t, bin, opts)
	backup.must(t, "walletpassphrase", nil, secret, 300)
	return legacy, n, backup, a, b, pass, historical
}

func TestDIP360WalletSweep(t *testing.T) {
	legacy, n, backup, a, b, pass, historical := startSweepWallets(t)
	var blocks, more []string
	n.must(t, "generatetoaddress", &blocks, 9, a, 1000000, 0)
	n.must(t, "generatetoaddress", &more, 1, b, 1000000, 0)
	blocks = append(blocks, more...)
	blocks = append(blocks, mineBlocks(t, n, 9, 0)...)
	blocks = append(blocks, mineBlocks(t, n, 55, 1)...)
	transfer(t, n, legacy, blocks)
	legacy.must(t, "walletpassphrase", nil, pass, 180)
	dir := t.TempDir()
	if os.Chmod(dir, 0700) != nil {
		t.Fatal("directory")
	}
	var key [32]byte
	rand.Read(key[:])
	cli := buildWalletCLI(t)
	ctx, cancel := context.WithTimeout(context.Background(), 180*time.Second)
	defer cancel()
	var plan migration.WalletReview
	run := func(name string, session map[string]any, dst any) {
		t.Helper()
		cmd := exec.CommandContext(ctx, string(cli), name, "-dir", dir)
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
		if cmd.Start() != nil {
			t.Fatal("wallet process")
		}
		defer in.Close()
		if json.NewEncoder(in).Encode(session) != nil {
			t.Fatal("session")
		}
		sc := bufio.NewScanner(out)
		read := func(v any) {
			t.Helper()
			if !sc.Scan() || json.Unmarshal(sc.Bytes(), v) != nil {
				t.Fatal("missing wallet response", name)
			}
			for _, s := range []string{legacy.auth, n.auth, backup.auth, hex.EncodeToString(key[:])} {
				if bytes.Contains(sc.Bytes(), []byte(s)) {
					t.Fatal("private wallet response leaked")
				}
			}
		}
		if name == "upgrade-wallet-regtest" {
			read(&plan)
			if len(plan.Batches) != 3 || plan.Transfer+plan.Fee != 10*fixtureAmount || plan.Fee > testCoin || plan.Rate <= 0 {
				t.Fatal("wallet plan")
			}
			var fee int64
			inputs := map[string]int{}
			for _, r := range plan.Batches {
				if r.Fee != (plan.Rate*int64(53+181*len(r.Inputs))+999)/1000 || r.Destination != hdNative(t, n, 3, 6, 0, int(r.Index)).Address {
					t.Fatal("fee or destination")
				}
				fee += r.Fee
				for _, v := range r.Inputs {
					if v.Address != r.Source {
						t.Fatal("merged sources")
					}
					inputs[v.Address]++
				}
			}
			if fee != plan.Fee || inputs[a] != 9 || inputs[b] != 1 {
				t.Fatal("missing source")
			}
			if _, err = in.Write([]byte(plan.PlanID + "\n")); err != nil {
				t.Fatal("confirmation")
			}
		}
		in.Close()
		read(dst)
		if name == "watch-wallet-regtest" && cmd.Process.Signal(os.Interrupt) != nil {
			t.Fatal("stop monitor")
		}
		if sc.Scan() || cmd.Wait() != nil || diag.Len() != 0 {
			t.Fatal("wallet exit")
		}
	}
	session := map[string]any{"StoreKey": hex.EncodeToString(key[:]), "Legacy": sweepEndpoint(t, legacy), "Active": sweepEndpoint(t, n), "Restored": sweepEndpoint(t, backup), "Account": 6, "MaxFeeKoinu": testCoin}
	var receipt migration.WalletAttempt
	run("upgrade-wallet-regtest", session, &receipt)
	legacy.must(t, "walletlock", nil)
	if receipt.PlanID != plan.PlanID || len(receipt.TxIDs) != 3 {
		t.Fatal("missing transaction")
	}
	for i, id := range receipt.TxIDs {
		if !inPool(t, n, id) {
			t.Fatal("not in pool")
		}
		var tx struct{ Vin, Vout []json.RawMessage }
		n.must(t, "getrawtransaction", &tx, id, 1)
		if len(tx.Vout) != 1 || len(tx.Vin) != len(plan.Batches[i].Inputs) {
			t.Fatal("unexpected change")
		}
	}
	mined := mineBlocks(t, n, 1, 1)
	transfer(t, n, legacy, mined)
	transfer(t, n, backup, append(blocks, mined...))
	for _, node := range []*node{n, backup} {
		var bal struct {
			Confirmed int64 `json:"confirmed_koinu"`
		}
		node.must(t, "getdip360hdbalance", &bal, 6)
		if bal.Confirmed != plan.Transfer {
			t.Fatal("wrong restored balance")
		}
	}
	monitor := map[string]any{"StoreKey": session["StoreKey"], "PlanID": plan.PlanID, "Legacy": sweepEndpoint(t, legacy)}
	var event migration.WalletUpdate
	run("watch-wallet-regtest", monitor, &event)
	if len(event.Previous.Inputs) != 10 || len(event.Current.Inputs) != 0 {
		t.Fatal("old balance")
	}
	// Read back the attempt in an offline process with no wallet endpoints.
	var recovered migration.WalletAttempt
	run("inspect-wallet-regtest", map[string]any{"StoreKey": session["StoreKey"], "PlanID": plan.PlanID}, &recovered)
	if recovered.PlanID != receipt.PlanID || !slices.Equal(recovered.TxIDs, receipt.TxIDs) {
		t.Fatal("offline reconciliation")
	}

	n.must(t, "generatetoaddress", &more, 1, b, 1000000, 1)
	more = append(more, mineBlocks(t, n, 61, 1)...)
	transfer(t, n, legacy, more)
	run("watch-wallet-regtest", monitor, &event)
	if len(event.Previous.Inputs) != 0 || len(event.Current.Inputs) != 1 || event.Current.Inputs[0].Address != b {
		t.Fatal("late payment missing after restart")
	}
	legacy.must(t, "invalidateblock", nil, more[0])
	run("watch-wallet-regtest", monitor, &event)
	if len(event.Previous.Inputs) != 1 || len(event.Current.Inputs) != 0 {
		t.Fatal("reorg not observed")
	}
	// Simulate a lost acknowledgement on the first of two transactions.
	legacy.must(t, "reconsiderblock", nil, more[0])
	awaitTip(t, legacy, more[len(more)-1])
	n.must(t, "generatetoaddress", &more, 1, a, 1000000, 1)
	more = append(more, mineBlocks(t, n, 61, 1)...)
	transfer(t, n, legacy, more)
	legacy.must(t, "walletpassphrase", nil, pass, 120)
	partial := t.TempDir()
	if os.Chmod(partial, 0700) != nil {
		t.Fatal("directory")
	}
	rand.Read(key[:])
	var approved string
	signs, sends := 0, 0
	bind := func(node *node) migration.UpgradeRPC {
		return func(_ context.Context, method string, dst any, args ...any) error {
			if method == "signrawtransaction" {
				signs++
			}
			if method == "sendrawtransaction" {
				saved, e := migration.ReadWalletAttempt(partial, key, approved)
				if e != nil || len(saved.TxIDs) != 2 || signs != 2 {
					t.Fatal("premature submission")
				}
				sends++
			}
			if err := node.call(method, dst, args...); err != nil {
				return err
			}
			if method == "sendrawtransaction" {
				return context.DeadlineExceeded
			}
			return nil
		}
	}
	w := migration.UpgradeWallets{Legacy: bind(legacy), Active: bind(n), Restored: bind(backup)}
	// A failure in the second proof must prevent even the first signature.
	// A failure in the second signing call must prevent every submission.
	for _, fault := range []string{"provedip360upgrade", "signrawtransaction"} {
		bad := w
		calls := 0
		stopSecond := func(rpc migration.UpgradeRPC) migration.UpgradeRPC {
			return func(c context.Context, method string, dst any, args ...any) error {
				if method == fault {
					calls++
					if calls == 2 {
						return context.DeadlineExceeded
					}
				}
				return rpc(c, method, dst, args...)
			}
		}
		wantSigns := 0
		if fault == "provedip360upgrade" {
			bad.Restored = stopSecond(w.Restored)
		} else {
			bad.Legacy = stopSecond(w.Legacy)
			wantSigns = 1
		}
		_, err := bad.UpgradeWalletOnce(ctx, partial, key, 6, testCoin, func(migration.WalletReview) bool { return true })
		if err == nil || calls != 2 || signs != wantSigns || sends != 0 {
			t.Fatal("unsafe batch ordering", fault, err)
		}
		signs = 0
	}
	interrupted, err := w.UpgradeWalletOnce(ctx, partial, key, 6, testCoin, func(r migration.WalletReview) bool { approved = r.PlanID; return true })
	if err != migration.ErrUpgradeUncertain || sends != 1 || len(interrupted.TxIDs) != 2 || !inPool(t, n, interrupted.TxIDs[0]) || inPool(t, n, interrupted.TxIDs[1]) {
		t.Fatal("partial submission", err)
	}
	report, e := migration.ReconcileWalletRegtest(ctx, w.Active, partial, key, approved, nil)
	if e != nil || len(report.Rows) != 2 || report.Rows[0].State != "mempool" || report.Rows[1].State != "inputs-visible" || sends != 1 || signs != 2 {
		t.Fatal("ambiguous prefix", e)
	}
	if _, err = w.UpgradeWalletOnce(ctx, partial, key, 6, testCoin, func(migration.WalletReview) bool { return true }); err == nil || signs != 2 || sends != 1 {
		t.Fatal("silent retry")
	}
	legacy.must(t, "walletlock", nil)
	t.Logf("DIP360 wallet historical_1_14_6=%t: two sources, ten inputs, three sweeps, one approval, restored balance, locked monitor restart, reorg and partial submission", historical)
}

func sweepEndpoint(t *testing.T, n *node) any {
	u, err := url.Parse(n.url)
	if err != nil {
		t.Fatal("test URL")
	}
	port, err := strconv.Atoi(u.Port())
	if err != nil {
		t.Fatal("test port")
	}
	return map[string]any{"Port": port, "User": "regtest", "Password": n.auth}
}
