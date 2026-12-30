package regtest

import (
	"bytes"
	"crypto/rand"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/dogecoinpq/dogecoin-pq/pkg/migration"
)

func wireID(t *testing.T, id string) [32]byte {
	t.Helper()
	raw, err := hex.DecodeString(id)
	if err != nil || len(raw) != 32 {
		t.Fatal("invalid transaction id")
	}
	slices.Reverse(raw)
	return [32]byte(raw)
}

func ownedScript(t *testing.T, n *node, addr string) []byte {
	t.Helper()
	var info struct {
		IsMine       bool
		ScriptPubKey string
	}
	n.must(t, "validateaddress", &info, addr)
	spk, err := hex.DecodeString(info.ScriptPubKey)
	if !info.IsMine || err != nil || len(spk) != 25 {
		t.Fatal("expected restored wallet to own a P2PKH address")
	}
	return spk
}

const backupName = "regtest-copy.dat"
const testCoin = 100000000
const migrated = fixtureAmount - 11*testCoin

// A new client constructs the exact destination and a separate legacy change
// output. The unmodified wallet signs the ordinary P2PKH input over both.
func migrationTemplate(id [32]byte, dest, change []byte) string {
	le := binary.LittleEndian
	b := le.AppendUint32(nil, 2)
	b = append(b, 1)
	b = append(b, id[:]...)
	b = le.AppendUint32(b, 0)
	b = append(b, 0)
	b = le.AppendUint32(b, 0xffffffff)
	b = append(b, 2)
	b = le.AppendUint64(b, uint64(migrated))
	b = append(b, byte(len(dest)))
	b = append(b, dest...)
	b = le.AppendUint64(b, 10*testCoin)
	b = append(b, byte(len(change)))
	b = append(b, change...)
	return hex.EncodeToString(le.AppendUint32(b, 0))
}

func signLegacy(t *testing.T, wallet *node, unsigned string) string {
	t.Helper()
	var result struct {
		Complete bool
		Hex      string
	}
	wallet.must(t, "signrawtransaction", &result, unsigned)
	if !result.Complete || result.Hex == "" {
		t.Fatal("legacy wallet could not sign the input")
	}
	return result.Hex
}

func checkCoin(t *testing.T, n *node, id string, index int, program []byte, coins int64) {
	t.Helper()
	// All fixtures here pay whole coins. Core emits a fixed decimal scale.
	var out *struct {
		Value        json.Number
		ScriptPubKey struct{ Hex string }
	}
	n.must(t, "gettxout", &out, id, index, false)
	if program == nil {
		if out != nil {
			t.Fatal("expected spent output")
		}
		return
	}
	if out == nil || out.ScriptPubKey.Hex != hex.EncodeToString(program) || out.Value.String() != fmt.Sprintf("%d.00000000", coins) {
		t.Fatal("unexpected confirmed script or value")
	}
}

// The stock wallet creates only disposable Regtest keys. The Go harness
// receives addresses and signed transactions, never exported private keys.
func TestRestoredLegacyMigration(t *testing.T) {
	bin := os.Getenv("DOGECOIND_WALLET")
	if bin == "" {
		t.Skip("set DOGECOIND_WALLET to a wallet-enabled stock Regtest daemon")
	}
	runWalletMigration(t, bin, "")
}

func TestHistoricalEncryptedMigration(t *testing.T) {
	old := os.Getenv("DOGECOIND_HISTORICAL")
	if old == "" {
		t.Skip("set DOGECOIND_HISTORICAL for the Core 1.14.6 encrypted wallet test")
	}
	bin := os.Getenv("DOGECOIND_WALLET")
	if bin == "" || os.Getenv("DOGECOIND_PQ") == "" {
		t.Fatal("historical migration requires DOGECOIND_WALLET and DOGECOIND_PQ")
	}
	runWalletMigration(t, bin, old)
}

// Core shuts down on encryption. Make a cold copy only after a clean exit,
// using exclusively the temporary data directory created by startNode.
func encryptedBackup(t *testing.T, n *node, pass string) {
	t.Helper()
	n.must(t, "encryptwallet", nil, pass)
	select {
	case err := <-n.done:
		n.stopped = true
		if err != nil {
			t.Fatalf("historical wallet shutdown failed: %v", err)
		}
	case <-time.After(30 * time.Second):
		t.Fatal("historical wallet did not stop after encryption")
	}
	src, err := os.Open(n.walletFile)
	if err != nil {
		t.Fatal(err)
	}
	defer src.Close()
	dst, err := os.OpenFile(filepath.Join(n.backupDir, backupName), os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		t.Fatal(err)
	}
	size, err := io.Copy(dst, src)
	closeErr := dst.Close()
	if err != nil || closeErr != nil {
		t.Fatalf("cold wallet backup failed: copy=%v close=%v", err, closeErr)
	}
	if size == 0 {
		t.Fatal("empty cold wallet backup")
	}
}

func expectWalletError(t *testing.T, n *node, code int, method string, args ...any) {
	t.Helper()
	rpc, ok := n.call(method, nil, args...).(*rpcError)
	if !ok || rpc.Code != code {
		t.Fatalf("expected wallet RPC error %d for %s", code, method)
	}
}

func runWalletMigration(t *testing.T, bin, old string) {
	t.Helper()
	cli := buildWalletCLI(t)
	sourceBin := bin
	if old != "" {
		sourceBin = old
	}
	original := startNode(t, sourceBin, options{wallet: true, historical: old != ""})
	var source, change string
	original.must(t, "getnewaddress", &source)
	original.must(t, "getrawchangeaddress", &change)
	if source == change {
		t.Fatal("change must use a fresh address")
	}
	miner := original
	var pass string
	if old != "" {
		pass = rand.Text()
		encryptedBackup(t, original, pass)
		// Funds arrive after the backup. Replay must discover them while locked.
		miner = startNode(t, bin, options{})
	}
	var first []string
	miner.must(t, "generatetoaddress", &first, 1, source, 1000000, 0)
	if len(first) != 1 {
		t.Fatal("expected one funding block")
	}
	var block struct{ Tx []string }
	miner.must(t, "getblock", &block, first[0], 1)
	if len(block.Tx) != 1 {
		t.Fatal("expected coinbase only")
	}
	funding := block.Tx[0]
	history := append(first, mineBlocks(t, miner, 18, 0)...)
	history = append(history, mineBlocks(t, miner, 42, 1)...)
	wallet := startNode(t, bin, options{wallet: true, restore: original})
	sourceScript := ownedScript(t, wallet, source)
	changeScript := ownedScript(t, wallet, change)
	up := startNode(t, os.Getenv("DOGECOIND_PQ"), options{pq: true, dual: true})
	transfer(t, miner, wallet, history)
	checkCoin(t, wallet, funding, 0, sourceScript, fixtureAmount/testCoin)
	transfer(t, wallet, up, history)
	checkCoin(t, up, funding, 0, sourceScript, fixtureAmount/testCoin)

	program, restore := prepareDual(t)
	// Plan from the restored wallet while it is still locked. Cross-check
	// the wire transaction against the independent legacy fixture builder.
	var rows json.RawMessage
	wallet.must(t, "listunspent", &rows, 1, 9999999, []string{source})
	snapshot, err := json.Marshal(map[string]any{"chain": "regtest", "unspent": rows, "targets": []migration.Target{{Dual: hex.EncodeToString(program), Change: change, Keep: 10 * testCoin}}})
	if err != nil {
		t.Fatal(err)
	}
	inv, err := migration.ReadInventory(bytes.NewReader(snapshot))
	if err != nil {
		t.Fatal(err)
	}
	plan, err := migration.PlanRegtest(inv, 1, testCoin)
	if err != nil || len(plan.Batches) != 1 {
		t.Fatalf("legacy planning failed: %v", err)
	}
	// Re-read Core immediately before signing. A stale plan must not
	// produce bytes for the wallet, even if the input is otherwise valid.
	rows = nil
	wallet.must(t, "listunspent", &rows, 1, 9999999, []string{source})
	fresh, err := json.Marshal(map[string]any{"chain": "regtest", "unspent": rows, "targets": inv.Targets})
	if err != nil {
		t.Fatal(err)
	}
	unsigned := cli.plan(t, fresh, plan.Digest).Batches[0].Unsigned
	if unsigned != plan.Batches[0].Unsigned {
		t.Fatal("CLI and in-process plan disagree")
	}
	wallet.must(t, "backupwallet", nil, backupName)
	if unsigned != migrationTemplate(wireID(t, funding), program, changeScript) {
		t.Fatal("unexpected migration template")
	}
	t.Log("automated preview matched the independent transaction template")
	if old != "" {
		expectWalletError(t, wallet, -13, "signrawtransaction", unsigned)
		expectWalletError(t, wallet, -14, "walletpassphrase", rand.Text(), 60)
		expectWalletError(t, wallet, -13, "signmessage", source, "regtest fixture")
		wallet.must(t, "walletpassphrase", nil, pass, 120)
		var signature string
		var valid bool
		wallet.must(t, "signmessage", &signature, source, "regtest fixture")
		miner.must(t, "verifymessage", &valid, source, signature, "regtest fixture")
		if !valid {
			t.Fatal("legacy message proof was not preserved")
		}
		miner.must(t, "verifymessage", &valid, source, signature, "different fixture")
		if valid {
			t.Fatal("modified legacy message accepted")
		}
		t.Log("Core 1.14.9 restored the encrypted 1.14.6 cold backup and verified legacy message ownership")
	}
	signed := signLegacy(t, wallet, unsigned)
	if old != "" {
		wallet.must(t, "walletlock", nil)
		expectWalletError(t, wallet, -13, "signrawtransaction", unsigned)
	}
	var id string
	wallet.must(t, "sendrawtransaction", &id, signed)
	// Persist each verified observation, then reopen and export it before
	// rechecking the restored snapshot. No in-memory history is required.
	journalDir, exportDir, anchorDir := t.TempDir(), t.TempDir(), t.TempDir()
	for _, dir := range []string{journalDir, exportDir, anchorDir} {
		if err := os.Chmod(dir, 0700); err != nil {
			t.Fatal(err)
		}
	}
	journalKey := make([]byte, 32)
	rand.Read(journalKey)
	defer clear(journalKey)
	sequence := 0

	reconcile := func(n *node, blockID string, was, confirmed bool) {
		t.Helper()
		var txout *struct{ Confirmations int64 }
		n.must(t, "gettxout", &txout, funding, 0, true)
		available := txout != nil
		pool := inPool(t, n, id)
		depth := int64(0)
		if blockID != "" {
			var info struct {
				Tx            []string
				Confirmations int64
			}
			n.must(t, "getblock", &info, blockID, 1)
			if !slices.Contains(info.Tx, id) {
				t.Fatal("missing migration transaction")
			}
			depth = max(info.Confirmations, 0)
		}
		vout := uint32(0)
		obs := migration.Observation{SignedHex: signed, TxID: id, InPool: &pool, Confirmations: &depth, WasConfirmed: &was, Inputs: []migration.InputCheck{{TxID: funding, Vout: &vout, Available: &available}}}
		raw, err := json.Marshal(migration.Checkpoint{Inventory: inv, Fee: testCoin, BatchSize: 1, Observations: []migration.Observation{obs}})
		if err != nil {
			t.Fatal(err)
		}
		sequence++
		report := cli.checkpoint(t, journalKey, raw, plan.Digest, journalDir, anchorDir, exportDir, sequence)
		if len(report.Batches) != 1 || report.AllConfirmed != confirmed || report.Batches[0].LostConfirmation != (was && !confirmed) {
			t.Fatal("checkpoint mismatch")
		}
		status := report.Batches[0].State
		if !confirmed && status != "mempool" && !(was && status == "reorg_review") {
			t.Fatalf("unexpected recovery state %s", status)
		}
		t.Logf("checkpoint state=%s lost_confirmation=%v", status, report.Batches[0].LostConfirmation)
	}
	reconcile(wallet, "", false, false)
	mined := mineBlocks(t, wallet, 1, 1)
	transfer(t, wallet, up, mined)
	for _, n := range []*node{wallet, up} {
		checkCoin(t, n, funding, 0, nil, 0)
		checkCoin(t, n, id, 0, program, migrated/testCoin)
		checkCoin(t, n, id, 1, changeScript, 10)
	}
	reconcile(up, mined[0], false, true)
	up.must(t, "invalidateblock", nil, mined[0])
	reconcile(up, mined[0], true, false)
	checkCoin(t, up, funding, 0, sourceScript, fixtureAmount/testCoin)
	checkCoin(t, up, id, 0, nil, 0)
	checkCoin(t, up, id, 1, nil, 0)
	up.must(t, "reconsiderblock", nil, mined[0])
	awaitTip(t, up, mined[0])
	reconcile(up, mined[0], true, true)
	t.Log("restored stock wallet signed the migration; rollback restored the legacy UTXO")

	// Discard in-process wallet state. A new stock node must discover
	// the change from a backup that predates signing and replay alone.
	wallet = startNode(t, bin, options{wallet: true, restore: wallet, savedBackup: true})
	transfer(t, miner, wallet, history)
	transfer(t, up, wallet, mined)
	checkCoin(t, wallet, funding, 0, nil, 0)
	checkCoin(t, wallet, id, 1, changeScript, 10)
	if !bytes.Equal(ownedScript(t, wallet, change), changeScript) {
		t.Fatal("lost change ownership")
	}
	t.Log("pre-signing backup recovered the confirmed legacy change on a fresh wallet node")

	// Spend each side independently. Rotate the dual destination and return
	// legacy change to a new address in the restored wallet.
	f := restore()
	f.outpoint = wireID(t, id)
	f.outputValue = migrated - testCoin
	var dualID, legacyID, next, raw string
	if old != "" {
		wallet.must(t, "walletpassphrase", nil, pass, 120)
	}
	wallet.must(t, "getnewaddress", &next)
	nextScript := ownedScript(t, wallet, next)
	wallet.must(t, "createrawtransaction", &raw, []map[string]any{{"txid": id, "vout": 1}}, map[string]int{next: 9})
	up.must(t, "sendrawtransaction", &legacyID, signLegacy(t, wallet, raw))
	if old != "" {
		wallet.must(t, "walletlock", nil)
	}
	proof := f.spend(t, f.ec, "dogecoin-pq:dual:regtest:v1", migrated)
	up.must(t, "sendrawtransaction", &dualID, hex.EncodeToString(proof))
	transfer(t, up, wallet, mineBlocks(t, up, 1, 1))
	for _, n := range []*node{wallet, up} {
		checkCoin(t, n, id, 0, nil, 0)
		checkCoin(t, n, id, 1, nil, 0)
		checkCoin(t, n, legacyID, 0, nextScript, 9)
		checkCoin(t, n, dualID, 0, f.destination, f.outputValue/testCoin)
	}
	t.Log("both nodes confirmed a new dual spend and an independent restored-wallet change spend")
}
