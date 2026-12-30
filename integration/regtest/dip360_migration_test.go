package regtest

import (
	"crypto/rand"
	"os"
	"strings"
	"testing"

	"github.com/dogecoinpq/dogecoin-pq/pkg/migration"
)

// A stock wallet never needs to understand the new spending rules.
// Use stripped block serialization for stock Core, including the coinbase.
func TestDIP360LegacyMigration(t *testing.T) {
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
	keep := ownedScript(t, legacy, change)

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
	dest := hdNative(t, n, 3, 4, 0, 0)
	if hdNative(t, restored, 3, 4, 0, 0) != dest {
		t.Fatal("destination backup mismatch")
	}
	var blocks []string
	n.must(t, "generatetoaddress", &blocks, 1, from, 1000000, 0)
	blocks = append(blocks, mineBlocks(t, n, 18, 0)...)
	blocks = append(blocks, mineBlocks(t, n, 42, 1)...)
	transfer(t, n, legacy, blocks)
	snapshot := func() migration.NativeMigration {
		t.Helper()
		var rows []migration.Coin
		var tip, active string
		legacy.must(t, "getbestblockhash", &tip)
		n.must(t, "getbestblockhash", &active)
		legacy.must(t, "listunspent", &rows, 1, 9999999, []string{from})
		if tip != active || len(rows) != 1 {
			t.Fatal("legacy snapshot mismatch")
		}
		ownedScript(t, legacy, change)
		return migration.NativeMigration{Chain: "regtest", Tip: tip, Source: rows[0], Version: 3, Destination: dest.Address,
			RecipientID: dest.ID, Change: change, Keep: 10 * testCoin, Fee: testCoin}
	}
	r := snapshot()
	p, err := migration.PreviewDIP360Regtest(r)
	if err != nil || p.Transfer != migrated {
		t.Fatal("legacy migration review")
	}
	unsigned, err := migration.UnsignedDIP360Regtest(snapshot(), p.PlanID)
	if err != nil || unsigned != migrationTemplate(wireID(t, r.Source.TxID), dest.program(t, 3), keep) {
		t.Fatal("migration bytes")
	}
	expectWalletError(t, legacy, -13, "signrawtransaction", unsigned)
	legacy.must(t, "walletpassphrase", nil, pass, 180)
	signed := signLegacy(t, legacy, unsigned)
	legacy.must(t, "walletlock", nil)
	if _, err := migration.VerifyDIP360Regtest(snapshot(), p.PlanID, signed[:len(signed)-8]+"01000000"); err == nil {
		t.Fatal("changed locktime")
	}
	id, err := migration.VerifyDIP360Regtest(snapshot(), strings.ToUpper(p.PlanID), signed)
	if err != nil {
		t.Fatal(err)
	}
	var sent string
	n.must(t, "sendrawtransaction", &sent, signed)
	if sent != id {
		t.Fatal("wrong migration txid")
	}
	block := mineBlocks(t, n, 1, 1)[0]
	hdNativeBalance(t, n, 4, migrated/testCoin, migrated/testCoin)
	n.must(t, "invalidateblock", nil, block)
	hdNativeBalance(t, n, 4, 0, 0)
	checkCoin(t, n, r.Source.TxID, 0, ownedScript(t, legacy, from), fixtureAmount/testCoin)
	n.must(t, "reconsiderblock", nil, block)
	transfer(t, n, legacy, []string{block})
	checkCoin(t, legacy, id, 1, keep, 10)
	// Prove continued control of the retained output without broadcasting it.
	var fresh string
	legacy.must(t, "walletpassphrase", nil, pass, 120)
	legacy.must(t, "getnewaddress", &fresh)
	var raw string
	legacy.must(t, "createrawtransaction", &raw, []map[string]any{{"txid": id, "vout": 1}}, map[string]int{fresh: 9})
	signLegacy(t, legacy, raw)
	legacy.must(t, "walletlock", nil)

	restored.must(t, "addnode", nil, n.peer, "onetry")
	awaitTip(t, restored, block)
	hdNativeBalance(t, restored, 4, migrated/testCoin, migrated/testCoin)
	next := hdNative(t, n, 3, 5, 0, 0)
	rows := [][]any{{next.Address, next.ID, migrated - testCoin}}
	var plan nativePlan
	restored.must(t, "plandip360payment", &plan, 4, rows, testCoin)
	restored.must(t, "senddip360hdpayment", &sent, 4, rows, testCoin, plan.ID)
	awaitNode(t, "restored native relay", func() bool { return inPool(t, n, sent) })
	checkNativeWire(t, restored, sent, id, dest.program(t, 3), next.program(t, 3), uint64(migrated))
	awaitTip(t, restored, mineBlocks(t, n, 1, 1)[0])
	hdNativeBalance(t, n, 5, migrated/testCoin-1, migrated/testCoin-1)
	checkCoin(t, n, id, 1, keep, 10)
	t.Logf("DIP360 migration historical_1_14_6=%t: encrypted stock restore, pinned P2PKH transfer, rollback, 10 DOGE legacy change signed, recovered HD spend confirmed", historical)
}
