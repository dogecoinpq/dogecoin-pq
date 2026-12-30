package regtest

import (
	"bytes"
	"crypto/rand"
	"encoding/json"
	"os"
	"slices"
	"strings"
	"testing"

	"github.com/dogecoinpq/dogecoin-pq/pkg/migration"
)

// Exercise the automatic planner with stock signing and independent receipts.
// Use stripped block serialization for stock Core, including the coinbase.
func TestDIP360Batches(t *testing.T)  { testDIP360Batches(t, "manual") }
func TestDIP360Executor(t *testing.T) { testDIP360Batches(t, "direct") }

func TestDIP360BackgroundMigration(t *testing.T) { testDIP360Batches(t, "background") }

func testDIP360Batches(t *testing.T, mode string) {
	stock, bin := os.Getenv("DOGECOIND_WALLET"), os.Getenv("DOGECOIND_NATIVE_WALLET")
	if stock == "" || bin == "" {
		t.Skip("requires stock and native wallet-enabled nodes")
	}
	old := os.Getenv("DOGECOIND_HISTORICAL")
	historical := old != ""
	if !historical {
		old = stock
	}
	src := startNode(t, old, options{wallet: true, historical: historical})
	var from, change string
	src.must(t, "getnewaddress", &from)
	src.must(t, "getrawchangeaddress", &change)
	pass := rand.Text()
	encryptedBackup(t, src, pass)
	legacy := startNode(t, stock, options{wallet: true, restore: src})
	ownedScript(t, legacy, from)
	ownedScript(t, legacy, change)

	opts := options{pq: true, dipVersion: 3, custody: true, wallet: true, hdPayments: true, listen: true}
	empty := startNode(t, bin, opts)
	secret := rand.Text()
	encryptedBackup(t, empty, secret)
	opts.restore = empty
	opts.strippedRPC = true
	n := startNode(t, bin, opts)
	opts.strippedRPC = false
	n.must(t, "walletpassphrase", nil, secret, 300)
	n.must(t, "initdip360hd", nil)
	opts.restore = n
	restored := startNode(t, bin, opts)
	restored.must(t, "walletpassphrase", nil, secret, 300)
	var blocks []string
	n.must(t, "generatetoaddress", &blocks, 3, from, 1000000, 0)
	blocks = append(blocks, mineBlocks(t, n, 16, 0)...)
	blocks = append(blocks, mineBlocks(t, n, 44, 1)...)
	transfer(t, n, legacy, blocks)
	origin := func() string { var hash string; n.must(t, "getblockhash", &hash, len(blocks)); return hash }
	fresh := func() []migration.Coin {
		var tip, other string
		n.must(t, "getbestblockhash", &tip)
		legacy.must(t, "getbestblockhash", &other)
		if tip != other {
			t.Fatal("different tips")
		}
		var rows []migration.Coin
		legacy.must(t, "listunspent", &rows, 1, 9999999, []string{from})
		return rows
	}
	inv := migration.NativeInventory{Chain: "regtest", Tip: blocks[len(blocks)-1], Version: 3, BatchSize: 2, Fee: testCoin, Unspent: fresh()}
	if len(inv.Unspent) != 3 {
		t.Fatal("expected three mature coins", len(inv.Unspent))
	}
	groups := 2
	if mode == "direct" {
		inv.BatchSize = 1
		groups = 3
	}
	for i := 0; i < groups; i++ {
		if i > 0 {
			legacy.must(t, "getrawchangeaddress", &change)
		}
		ownedScript(t, legacy, change)
		dest := hdNative(t, n, 3, 4, 0, i)
		if hdNative(t, restored, 3, 4, 0, i) != dest {
			t.Fatal("backup mismatch")
		}
		inv.Targets = append(inv.Targets, migration.NativeTarget{Destination: dest.Address, RecipientID: dest.ID, Change: change, Keep: 10 * testCoin})
	}
	p, err := migration.PlanDIP360Regtest(inv)
	if err != nil || len(p.Groups) != groups {
		t.Fatal("plan", err)
	}
	state, err := migration.StartDIP360Regtest(inv, p.PlanID)
	if err != nil {
		t.Fatal(err)
	}
	key := make([]byte, 32)
	rand.Read(key)
	r := migration.JournalRequest{Directory: t.TempDir(), Anchor: t.TempDir(), PlanID: p.PlanID, Head: "empty"}
	for _, dir := range []string{r.Directory, r.Anchor} {
		if err := os.Chmod(dir, 0700); err != nil {
			t.Fatal(err)
		}
	}
	save := func(valid bool) {
		t.Helper()
		data, err := json.Marshal(state)
		if err != nil {
			t.Fatal(err)
		}
		r.Append = bytes.NewReader(data)
		_, err = migration.JournalDIP360Regtest(r, key)
		if !valid {
			if err == nil {
				t.Fatal("accepted invalid transition")
			}
			return
		}
		if err != nil {
			t.Fatal(err)
		}
		r.Append = nil
		r.Head = "anchored"
		state, _, err = migration.ResumeDIP360Regtest(r, key)
		if err != nil {
			t.Fatal(err)
		}
	}
	save(true)
	if mode == "background" {
		exerciseJob(t, n, legacy, r, key, pass, from, len(blocks), historical)
		return
	}
	if mode == "direct" {
		exerciseDriver(t, n, legacy, r, key, pass, origin, fresh, len(blocks), historical)
		return
	}
	for j := range p.Groups {
		i, raw, err := migration.NextDIP360Regtest(*state, p.PlanID, origin(), fresh())
		if err != nil || i != j {
			t.Fatal("advance", err)
		}
		legacy.must(t, "walletpassphrase", nil, pass, 120)
		signed := signLegacy(t, legacy, raw)
		legacy.must(t, "walletlock", nil)
		var decoded struct{ TxID string }
		legacy.must(t, "decoderawtransaction", &decoded, signed)
		o := &state.Observations[i]
		o.TxID = decoded.TxID
		o.SignedHex = signed[:len(signed)-8] + "01000000"
		save(false)
		o.SignedHex = signed
		save(true)
		if _, _, err := migration.NextDIP360Regtest(*state, p.PlanID, origin(), fresh()); err == nil {
			t.Fatal("signed replay")
		}
		var id string
		n.must(t, "sendrawtransaction", &id, state.Observations[i].SignedHex)
		if !strings.EqualFold(id, decoded.TxID) {
			t.Fatal("txid")
		}
		block := mineBlocks(t, n, 1, 1)[0]
		observe := func(depth int64) {
			o := &state.Observations[i]
			var info struct {
				Confirmations int64
				Tx            []string
			}
			n.must(t, "getblock", &info, block)
			if !slices.Contains(info.Tx, id) || max(info.Confirmations, 0) != depth {
				t.Fatal("unexpected confirmation")
			}
			*o.Confirmations = depth
			*o.WasConfirmed = *o.WasConfirmed || depth > 0
			*o.InPool = inPool(t, n, id)
			for _, in := range o.Inputs {
				var coin json.RawMessage
				n.must(t, "gettxout", &coin, in.TxID, *in.Vout, true)
				*in.Available = len(coin) > 0 && string(coin) != "null"
			}
			save(true)
		}
		observe(1)

		if i == 0 {
			n.must(t, "invalidateblock", nil, block)
			observe(0)
			var remaining []migration.Coin
			for _, row := range inv.Unspent {
				if row.TxID == p.Groups[1].Inputs[0].TxID {
					remaining = append(remaining, row)
				}
			}
			if _, _, err := migration.NextDIP360Regtest(*state, p.PlanID, origin(), remaining); err == nil {
				t.Fatal("reorg advanced")
			}
			n.must(t, "reconsiderblock", nil, block)
			observe(1)
		}
		transfer(t, n, legacy, []string{block})
		checkCoin(t, legacy, id, 1, ownedScript(t, legacy, p.Groups[i].Change), 10)
	}
	_, s, err := migration.ResumeDIP360Regtest(r, key)
	if err != nil || !s.Report.AllConfirmed || len(fresh()) != 0 {
		t.Fatal("unfinished migration", err)
	}
	archive := t.TempDir()
	if err := os.Chmod(archive, 0700); err != nil {
		t.Fatal(err)
	}
	exported, err := migration.ArchiveDIP360Regtest(r, key, archive)
	if err != nil || exported.ArchiveBytes >= exported.SnapshotBytes {
		t.Fatal("archive export", err)
	}
	audit, err := migration.InspectDIP360Archive(archive, r.PlanID, s.Head, key)
	if err != nil || !slices.Equal(exported.Entries, audit.Entries) || len(audit.Entries) != 7 || !audit.Entries[3].NeedsReview || audit.Entries[4].Progress.Confirmed != 1 || !audit.Entries[6].Progress.Complete {
		t.Fatal("archive lost reorg evidence", err)
	}
	t.Logf("DIP360 archive: %d snapshots, %d bytes to %d sealed bytes, reorg and completion retained", s.Count, exported.SnapshotBytes, exported.ArchiveBytes)
	const total = 3*fixtureAmount/testCoin - 22
	hdNativeBalance(t, n, 4, total, total)
	t.Logf("DIP360 batches historical_1_14_6=%t: 3 inputs, 2 groups, %d encrypted checkpoints, reorg pause and recovery, both change outputs retained", historical, s.Count)
}
