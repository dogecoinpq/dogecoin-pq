package regtest

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/dogecoinpq/dogecoin-pq/pkg/migration"
)

func TestDIP360WalletPages(t *testing.T) {
	legacy, n, backup, a, b, pass, historical := startSweepWallets(t)
	var blocks, more []string
	n.must(t, "generatetoaddress", &blocks, 19, a, 1000000, 0)
	n.must(t, "generatetoaddress", &more, 238, a, 1000000, 1)
	blocks = append(blocks, more...)
	n.must(t, "generatetoaddress", &more, 1, b, 1000000, 1)
	blocks = append(blocks, more...)
	blocks = append(blocks, mineBlocks(t, n, 61, 1)...)
	transfer(t, n, legacy, blocks)
	legacy.must(t, "walletpassphrase", nil, pass, 240)
	dir := t.TempDir()
	if os.Chmod(dir, 0700) != nil {
		t.Fatal("directory")
	}
	var key [32]byte
	rand.Read(key[:])
	cli := buildWalletCLI(t)
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	defer cancel()
	cmd := exec.CommandContext(ctx, string(cli), "upgrade-wallet-pages-regtest", "-dir", dir)
	cmd.Env = []string{"GOMAXPROCS=2"}
	in, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal("input")
	}
	out, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal("output")
	}
	if cmd.Start() != nil {
		t.Fatal("start")
	}
	defer in.Close()
	defer func() {
		if cmd.ProcessState == nil {
			cancel()
			cmd.Wait()
		}
	}()
	session := map[string]any{"StoreKey": hex.EncodeToString(key[:]), "Legacy": sweepEndpoint(t, legacy), "Active": sweepEndpoint(t, n), "Restored": sweepEndpoint(t, backup), "Account": 3, "MaxFeeKoinu": 20 * testCoin}
	if json.NewEncoder(in).Encode(session) != nil {
		t.Fatal("session")
	}
	sc := bufio.NewScanner(out)
	read := func(dst any) {
		t.Helper()
		if !sc.Scan() || json.Unmarshal(sc.Bytes(), dst) != nil {
			t.Fatal("missing response")
		}
		for _, secret := range []string{legacy.auth, n.auth, backup.auth, hex.EncodeToString(key[:])} {
			if bytes.Contains(sc.Bytes(), []byte(secret)) {
				t.Fatal("session leak")
			}
		}
	}
	var review struct{ PlanID string }
	read(&review)
	if len(review.PlanID) != 64 {
		t.Fatal("plan ID")
	}
	if _, err = in.Write([]byte("STORED " + review.PlanID + "\n")); err != nil {
		t.Fatal("ack")
	}
	in.Close()
	var link struct{ WizardURL string }
	read(&link)
	// Drain the result concurrently, even on hosts with a small pipe buffer.
	result := make(chan []byte, 1)
	go func() {
		if sc.Scan() {
			result <- bytes.Clone(sc.Bytes())
		} else {
			result <- nil
		}
	}()
	block := exerciseConsole(t, ctx, link.WizardURL, review.PlanID, n)
	var receipt struct {
		Result  string
		Attempt migration.WalletAttempt
		Status  migration.WalletStatus
	}
	data := <-result
	if json.Unmarshal(data, &receipt) != nil {
		t.Fatal("missing receipt")
	}
	for _, secret := range []string{legacy.auth, n.auth, backup.auth, hex.EncodeToString(key[:])} {
		if bytes.Contains(data, []byte(secret)) {
			t.Fatal("receipt leak")
		}
	}
	if sc.Scan() || cmd.Wait() != nil || receipt.Result != "observed" || len(receipt.Status.Rows) != 34 || receipt.Attempt.PlanID != review.PlanID || len(receipt.Attempt.TxIDs) != 34 {
		t.Fatal("incomplete page submission")
	}
	legacy.must(t, "walletlock", nil)
	for i, row := range receipt.Status.Rows {
		if row.State != "mempool" || row.TxID != receipt.Attempt.TxIDs[i] {
			t.Fatal("mempool readback")
		}
	}

	verify := func(want string) {
		var report migration.WalletStatus
		request := map[string]any{"StoreKey": session["StoreKey"], "Active": session["Active"], "PlanID": review.PlanID}
		raw, _ := json.Marshal(request)
		cli.call(t, raw, &report, "reconcile-wallet-regtest", "-dir", dir)
		if report.PlanID != review.PlanID || len(report.Rows) != 34 {
			t.Fatal("incomplete recovery")
		}
		for i, row := range report.Rows {
			if row.TxID != receipt.Attempt.TxIDs[i] || row.State != want {
				t.Fatal("unexpected status", row.State)
			}
		}
	}
	verify("confirmed")
	n.must(t, "invalidateblock", nil, block)
	verify("mempool")
	n.must(t, "reconsiderblock", nil, block)
	verify("confirmed")
	t.Logf("Paged Regtest sweep historical_1_14_6=%t: 258 inputs, 34 transactions, 5 pages, one approval, mempool, confirmation, restart and reorg", historical)
}

func exerciseConsole(t *testing.T, ctx context.Context, link, id string, n *node) string {
	t.Helper()
	u, err := url.Parse(link)
	if err != nil || u.Scheme != "http" || u.Hostname() != "127.0.0.1" || len(u.Fragment) < 20 {
		t.Fatal("wizard endpoint")
	}
	origin := "http://" + u.Host
	client := &http.Client{Transport: &http.Transport{Proxy: nil}, Timeout: 10 * time.Second}
	defer client.CloseIdleConnections()
	type view struct {
		Status                     *migration.WalletStatus
		PlanID                     string
		Page, Pages, Count, Inputs int
		Batches                    []struct{ Inputs []struct{ Outpoint string } }
		Progress                   migration.WalletProgress
	}
	action := func(name string) view {
		t.Helper()
		req, err := http.NewRequestWithContext(ctx, "POST", origin+"/action", strings.NewReader(name))
		if err != nil {
			t.Fatal("request")
		}
		req.Header.Set("Origin", origin)
		req.Header.Set("Authorization", "Bearer "+u.Fragment)
		resp, err := client.Do(req)
		if err != nil {
			t.Fatal("wizard connection")
		}
		defer resp.Body.Close()
		var v view
		if resp.StatusCode != 200 || json.NewDecoder(resp.Body).Decode(&v) != nil || v.PlanID != id {
			t.Fatal("wizard state", resp.StatusCode)
		}
		return v
	}
	v := action("status")
	seen := map[string]bool{}
	for i := 1; i <= 5; i++ {
		if v.Count != 34 || v.Inputs != 258 || v.Page != i || v.Pages != 5 || len(v.Batches) != min(8, 34-8*(i-1)) {
			t.Fatal("page boundary")
		}
		for _, b := range v.Batches {
			for _, in := range b.Inputs {
				if seen[in.Outpoint] {
					t.Fatal("duplicate")
				}
				seen[in.Outpoint] = true
			}
		}
		if i < 5 {
			v = action("next " + strconv.Itoa(i))
		}
	}
	if len(seen) != 258 {
		t.Fatal("inventory omitted")
	}
	v = action("approve " + id)
	for v.Progress.Stage != "observed" {
		if v.Progress.Stage == "uncertain" || v.Progress.Stage == "stopped" {
			t.Fatal("stopped", v.Progress.Stage)
		}
		time.Sleep(100 * time.Millisecond)
		v = action("status")
	}
	if v.Status == nil || len(v.Status.Rows) != 34 {
		t.Fatal("missing observations")
	}
	for _, row := range v.Status.Rows {
		if row.State != "mempool" || !inPool(t, n, row.TxID) {
			t.Fatal("mempool readback")
		}
	}
	block := mineBlocks(t, n, 1, 1)[0]
	awaitNode(t, "live confirmation refresh", func() bool {
		current := action("status")
		if current.Status == nil || current.Status.Tip != block || len(current.Status.Rows) != 34 {
			return false
		}
		for _, row := range current.Status.Rows {
			if row.State != "confirmed" || row.Confirmations != 1 {
				return false
			}
		}
		return true
	})
	action("close")
	return block
}
