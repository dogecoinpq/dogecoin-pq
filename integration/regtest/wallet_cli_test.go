package regtest

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/dogecoinpq/dogecoin-pq/pkg/migration"
)

// Each operation starts the shipped CLI without inheriting node settings.
// Never print its arguments, stdin, stdout or stderr on failure.
type walletCLI string

func buildWalletCLI(t *testing.T) walletCLI {
	t.Helper()
	bin := filepath.Join(t.TempDir(), "dogepq")
	// The container may mount a checkout owned by the runner. The
	// temporary test binary needs no VCS metadata or Git configuration.
	cmd := exec.Command("go", "build", "-buildvcs=false", "-o", bin, "../../cmd/dogepq")
	cmd.Stderr = os.Stderr
	if err := cmd.Run(); err != nil {
		t.Fatalf("build dogepq: %v", err)
	}
	return walletCLI(bin)
}

func (cli walletCLI) call(t *testing.T, input []byte, dst any, args ...string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, string(cli), args...)
	cmd.Env = []string{"GOMAXPROCS=2"}
	cmd.Stdin = bytes.NewReader(input)
	var out, diag bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &diag
	err := cmd.Run()
	if bytes.Contains(out.Bytes(), []byte("PRIVATE_LABEL")) || bytes.Contains(diag.Bytes(), []byte("PRIVATE_LABEL")) {
		t.Fatal("private label in CLI output")
	}
	if dst == nil {
		if exit, ok := err.(*exec.ExitError); !ok || exit.ExitCode() != 1 || out.Len() != 0 || !bytes.HasPrefix(diag.Bytes(), []byte("error: ")) {
			t.Fatalf("%s did not reject input cleanly", args[0])
		}
		return
	}
	if err != nil || diag.Len() != 0 || json.Unmarshal(out.Bytes(), dst) != nil {
		t.Fatalf("unexpected %s result", args[0])
	}
	// The report must contain only the typed, redacted fields, in CLI order.
	if args[0] != "plan-regtest" {
		canonical, e := json.Marshal(dst)
		if e != nil || !bytes.Equal(canonical, bytes.TrimSpace(out.Bytes())) {
			t.Fatal("noncanonical recovery report")
		}
	}
}

func (cli walletCLI) plan(t *testing.T, snapshot []byte, id string) migration.Preview {
	t.Helper()
	args := []string{"plan-regtest", "-fee-koinu", strconv.Itoa(testCoin), "-batch-size", "1", "-expect"}
	cli.call(t, snapshot, nil, append(args, strings.Repeat("0", 64))...)
	var plan migration.Preview
	cli.call(t, snapshot, &plan, append(args, id)...)
	if len(plan.Batches) != 1 || plan.Chain != "regtest" {
		t.Fatal("unexpected CLI plan")
	}
	return plan
}

func (cli walletCLI) checkpoint(t *testing.T, key, raw []byte, plan, dir, anchor, dest string, seq int) migration.Report {
	t.Helper()
	source := filepath.Join(dest, "input-"+strconv.Itoa(seq)+".local.json")
	if err := os.WriteFile(source, raw, 0600); err != nil {
		t.Fatal("write test checkpoint")
	}
	head := "anchored"
	if seq == 1 {
		head = "empty"
	}
	args := []string{"journal-regtest", "-dir", dir, "-anchor", anchor, "-expect", plan, "-head"}
	var saved migration.JournalStatus
	cli.call(t, key, &saved, append(args, head, "-append", source)...)
	if !saved.Anchored || saved.InspectedOnly || saved.Count != seq || saved.Report == nil {
		t.Fatal("missing receipt")
	}
	restore := filepath.Join(dest, "restored-"+strconv.Itoa(seq)+".local.json")
	read := append(args, "anchored", "-restore", restore)
	wrong := make([]byte, 32)
	rand.Read(wrong)
	cli.call(t, wrong, nil, read...)
	if _, err := os.Lstat(restore); !os.IsNotExist(err) {
		t.Fatal("unexpected export on failed restore")
	}
	cli.call(t, key, nil, append(args, strings.Repeat("0", 64))...)
	var reopened migration.JournalStatus
	cli.call(t, key, &reopened, read...)
	cli.call(t, key, nil, read...) // Never overwrite the recovered checkpoint.
	if info, err := os.Lstat(restore); err != nil || !info.Mode().IsRegular() || info.Mode().Perm() != 0600 {
		t.Fatal("unsafe private checkpoint export")
	}
	restored, err := os.ReadFile(restore)
	if err != nil || !bytes.Equal(restored, raw) {
		t.Fatal("restored journal differs")
	}
	cli.call(t, restored, nil, "reconcile-regtest", "-expect", strings.Repeat("0", 64))
	var report migration.Report
	cli.call(t, restored, &report, "reconcile-regtest", "-expect", plan)
	a, ea := hex.DecodeString(saved.Head)
	b, eb := hex.DecodeString(reopened.Head)
	if ea != nil || eb != nil || len(a) != 32 || subtle.ConstantTimeCompare(a, b) != 1 {
		t.Fatal("restored head changed")
	}
	if !reopened.Anchored || reopened.InspectedOnly || reopened.Count != seq || reopened.Report == nil ||
		len(report.Batches) != 1 || len(saved.Report.Batches) != 1 || len(reopened.Report.Batches) != 1 ||
		saved.Report.Batches[0] != report.Batches[0] || reopened.Report.Batches[0] != report.Batches[0] ||
		saved.Report.AllConfirmed != report.AllConfirmed || reopened.Report.AllConfirmed != report.AllConfirmed {
		t.Fatal("disagreeing cross-process reports")
	}
	t.Logf("CLI reopened externally anchored migration record %d", seq)
	return report
}

// Exercise subprocess wiring even on builders without wallet-enabled Core.
func TestWalletCLIRecovery(t *testing.T) {
	cli := buildWalletCLI(t)
	snapshot := []byte(`{"chain":"regtest","unspent":[{"txid":"` + strings.Repeat("12", 32) + `","vout":0,"amount":2,"address":"mfcGAzvis9JQAb6avB6WBGiGrgWzLxuGaC","scriptPubKey":"76a914` + strings.Repeat("01", 20) + `88ac","solvable":true,"spendable":true,"confirmations":6,"account":"PRIVATE_LABEL"}],"targets":[{"dual_script":"254450514801` + strings.Repeat("ab", 32) + `756d6d6d6d76a914` + strings.Repeat("cd", 20) + `88ac","full_batch":true}]}`)
	inv, err := migration.ReadInventory(bytes.NewReader(snapshot))
	if err != nil {
		t.Fatal(err)
	}
	plan, err := migration.PlanRegtest(inv, 1, testCoin)
	if err != nil {
		t.Fatal(err)
	}
	if cli.plan(t, snapshot, plan.Digest).Batches[0].Unsigned != plan.Batches[0].Unsigned {
		t.Fatal("preview changed")
	}
	raw := []byte(`{"inventory":` + string(snapshot) + `,"batch_size":1,"fee_koinu":100000000,"observations":[{"inputs":[{"txid":"` + strings.Repeat("12", 32) + `","vout":0,"available":true}],"in_mempool":false,"confirmations":0,"was_confirmed":false}]}`)
	key := make([]byte, 32)
	rand.Read(key)
	defer clear(key)
	dir, anchor, dest := t.TempDir(), t.TempDir(), t.TempDir()
	for _, path := range []string{dir, anchor, dest} {
		if os.Chmod(path, 0700) != nil {
			t.Fatal("private directory")
		}
	}
	for i := 1; i <= 2; i++ {
		report := cli.checkpoint(t, key, raw, plan.Digest, dir, anchor, dest, i)
		if report.AllConfirmed || report.Batches[0].State != "untracked_review" {
			t.Fatal("unexpected unsigned status")
		}
	}
}
