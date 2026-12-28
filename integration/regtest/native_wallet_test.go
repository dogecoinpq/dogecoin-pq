package regtest

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"os"
	"strings"
	"testing"

	"github.com/dogecoinpq/dogecoin-pq/pkg/migration"
)

// Only the isolated wallet-enabled Linux overlay registers this experimental
// RPC. The ordinary signing and broadcast calls remain separate and explicit.
func TestNativeWalletMigration(t *testing.T) {
	bin := os.Getenv("DOGECOIND_NATIVE_WALLET")
	if bin == "" {
		t.Skip("requires the wallet-enabled Regtest overlay")
	}
	const method = "previewdualmigration"
	off := startNode(t, bin, options{wallet: true, pq: true, dual: true})
	expectWalletError(t, off, -32601, method)
	n := startNode(t, bin, options{wallet: true, pq: true, dual: true, nativePreview: true})
	var source, change, external string
	n.must(t, "getnewaddress", &source)
	n.must(t, "getrawchangeaddress", &change)
	off.must(t, "getnewaddress", &external)
	var funding []string
	n.must(t, "generatetoaddress", &funding, 1, source, 1000000, 0)
	if len(funding) != 1 {
		t.Fatal("missing funding block")
	}
	var block struct{ Tx []string }
	n.must(t, "getblock", &block, funding[0], 1)
	if len(block.Tx) != 1 {
		t.Fatal("unexpected funding transactions")
	}
	id := block.Tx[0]
	program, restore := prepareDual(t)
	dual := hex.EncodeToString(program)
	args := []any{id, 0, dual, change, 10 * testCoin, testCoin}
	expectWalletError(t, n, -8, method, args...) // immature
	mineBlocks(t, n, 18, 0)
	mineBlocks(t, n, 42, 1)
	reused := bytes.Clone(program)
	copy(reused[46:66], ownedScript(t, n, source)[3:23])
	for _, bad := range []struct {
		i int
		v any
	}{
		{0, strings.Repeat("0", 64)}, {1, -1}, {2, "00" + dual[2:]}, {2, dual[:12] + strings.Repeat("0", 64) + dual[76:]},
		{2, dual[:92] + strings.Repeat("0", 40) + dual[132:]}, {2, hex.EncodeToString(reused)},
		{4, 1}, {4, fixtureAmount - testCoin}, {4, 0.5}, {5, 1000 * testCoin}, {3, source}, {3, external}, {4, 0}, {4, int64(1<<63 - 1)}, {5, -1}, {5, fixtureAmount},
	} {
		altered := append([]any(nil), args...)
		altered[bad.i] = bad.v
		expectWalletError(t, n, -8, method, altered...)
	}
	var locked bool
	coins := []map[string]any{{"txid": id, "vout": 0}}
	n.must(t, "lockunspent", &locked, false, coins)
	if !locked {
		t.Fatal("failed to lock coin")
	}
	expectWalletError(t, n, -8, method, args...)
	n.must(t, "lockunspent", &locked, true, coins)
	var rows json.RawMessage
	n.must(t, "listunspent", &rows, 1, 9999999, []string{source})
	raw, err := json.Marshal(map[string]any{"chain": "regtest", "unspent": rows, "targets": []migration.Target{{Dual: dual, Change: change, Keep: 10 * testCoin}}})
	if err != nil {
		t.Fatal(err)
	}
	inv, err := migration.ReadInventory(bytes.NewReader(raw))
	if err != nil {
		t.Fatal(err)
	}
	plan, err := migration.PlanRegtest(inv, 1, testCoin)
	if err != nil || len(plan.Batches) != 1 {
		t.Fatal("expected one batch")
	}
	var preview struct {
		Unsigned string `json:"unsigned_hex"`
		Transfer int64  `json:"transfer_koinu"`
		Keep     int64  `json:"keep_koinu"`
		Fee      int64  `json:"fee_koinu"`
	}
	n.must(t, method, &preview, args...)
	if preview.Unsigned != plan.Batches[0].Unsigned || preview.Unsigned != migrationTemplate(wireID(t, id), program, ownedScript(t, n, change)) ||
		preview.Transfer != migrated || preview.Keep != 10*testCoin || preview.Fee != testCoin {
		t.Fatal("native preview does not match the independent template and Go planner")
	}
	var pool []string
	n.must(t, "getrawmempool", &pool)
	if len(pool) != 0 {
		t.Fatal("preview broadcast a transaction")
	}
	checkCoin(t, n, id, 0, ownedScript(t, n, source), fixtureAmount/testCoin)
	var txid string
	n.must(t, "sendrawtransaction", &txid, signLegacy(t, n, preview.Unsigned))
	expectWalletError(t, n, -8, method, args...)
	mineBlocks(t, n, 1, 1)
	checkCoin(t, n, txid, 0, program, migrated/testCoin)
	checkCoin(t, n, txid, 1, ownedScript(t, n, change), 10)
	f := restore()
	f.outpoint = wireID(t, txid)
	f.outputValue = migrated - testCoin
	proof := f.spend(t, f.ec, "dogecoin-pq:dual:regtest:v1", migrated)
	var child string
	n.must(t, "sendrawtransaction", &child, hex.EncodeToString(proof))
	mineBlocks(t, n, 1, 1)
	checkCoin(t, n, child, 0, f.destination, f.outputValue/testCoin)
	t.Log("native wallet preview matched Go and independent wire bytes; legacy funding, change and restored dual spend confirmed")
}
