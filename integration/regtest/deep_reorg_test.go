package regtest

import (
	"encoding/hex"
	"math/big"
	"os"
	"slices"
	"testing"

	"github.com/dogecoinpq/dogecoin-pq/pkg/address"
	"github.com/dogecoinpq/dogecoin-pq/pkg/audit"
	"github.com/dogecoinpq/dogecoin-pq/pkg/hd"
	"github.com/dogecoinpq/dogecoin-pq/pkg/pqc"
	"github.com/dogecoinpq/dogecoin-pq/pkg/recovery"
)

func reorgMakeDualSlot(t *testing.T, w *recovery.Wallet, branch, index uint32) dualFixture {
	t.Helper()
	ec, pq, err := w.DualKeys(branch, index)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		ec.Zero()
		clear(pq.PrivateKey)
	})
	hash, err := address.PubKeyHash(pq.Algorithm, pq.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	ecHash := audit.Hash160(ec.PubKey().SerializeCompressed())
	spk := append([]byte{37, 'D', 'P', 'Q', 'H', 1}, hash[:]...)
	spk = append(spk, 0x75, 0x6d, 0x6d, 0x6d, 0x6d, 0x76, 0xa9, 20)
	spk = append(spk, ecHash[:]...)
	spk = append(spk, 0x88, 0xac)
	return dualFixture{ec: ec, pq: pq, program: spk, destination: spk}
}

// TestDualCompetingAuxPoWDeepReorg exercises a natural multi-block P2P
// reorganization between two competing valid dual-signature double-spends
// (2-block Branch A vs 3-block Branch B across an A <-> stock <-> B loopback
// topology), followed by a 4-block heavier invalid-PQ Branch C control proving
// upgraded nodes never reorg onto invalid PQ history.
func TestDualCompetingAuxPoWDeepReorg(t *testing.T) {
	pqBin := os.Getenv("DOGECOIND_PQ")
	stockBin := os.Getenv("DOGECOIND")
	if pqBin == "" || stockBin == "" {
		t.Skip("set DOGECOIND_PQ and DOGECOIND for deep AuxPoW reorg Regtest")
	}

	w, blob, key, err := recovery.Generate(recovery.Plan{
		Network:   address.Regtest,
		Profile:   recovery.DualRegtest,
		Algorithm: pqc.AlgHybridSecp256k1MLDSA44,
		Counts:    [3]uint32{2, 2},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer w.Close()
	defer clear(blob)
	defer clear(key)

	slot0 := reorgMakeDualSlot(t, w, hd.ChangeExternal, 0)
	destA := reorgMakeDualSlot(t, w, hd.ChangeExternal, 1)
	destB := reorgMakeDualSlot(t, w, hd.ChangeInternal, 0)
	destC := reorgMakeDualSlot(t, w, hd.ChangeInternal, 1)

	const ctx = "dogecoin-pq:dual:regtest:v1"
	const fee = int64(100_000_000)

	// Start upgraded nodeA (listening), stock relay (listening), and isolated upgraded nodeB (listening).
	nodeA := startNode(t, pqBin, options{pq: true, dual: true, listen: true})
	stock := startNode(t, stockBin, options{listen: true})
	nodeB := startNode(t, pqBin, options{pq: true, dual: true, listen: true})

	// Shared ancestry: height 1..60 (slot0 coinbase funding matured).
	var fundBlocks []string
	nodeA.must(t, "generatedualfixture", &fundBlocks, hex.EncodeToString(slot0.program[6:38])+hex.EncodeToString(slot0.program[46:66]))
	if len(fundBlocks) != 1 {
		t.Fatal("missing funding block")
	}
	var fundBlk struct{ Tx []string }
	nodeA.must(t, "getblock", &fundBlk, fundBlocks[0], 1)
	if len(fundBlk.Tx) != 1 {
		t.Fatal("unexpected funding block contents")
	}
	fundIDBytes, err := hex.DecodeString(fundBlk.Tx[0])
	if err != nil || len(fundIDBytes) != 32 {
		t.Fatal("bad funding txid")
	}
	slices.Reverse(fundIDBytes)
	slot0.outpoint = [32]byte(fundIDBytes)
	slot0.outputValue = fixtureAmount - fee

	history := append([]string{fundBlocks[0]}, mineBlocks(t, nodeA, 18, 0)...)
	history = append(history, mineBlocks(t, nodeA, 41, 1)...)
	tip60 := history[len(history)-1]

	// Sync stock via P2P from nodeA, and seed disconnected nodeB with exact height 60 history.
	stock.must(t, "addnode", nil, nodeA.peer, "onetry")
	awaitTip(t, stock, tip60)
	transfer(t, nodeA, nodeB, history)
	awaitTip(t, nodeB, tip60)

	// Build two competing valid dual-signature double-spends of slot0 -> destA vs destB.
	spendA := slot0
	spendA.destination = destA.program
	txARaw := spendA.spend(t, spendA.ec, ctx, fixtureAmount)

	spendB := slot0
	spendB.destination = destB.program
	txBRaw := spendB.spend(t, spendB.ec, ctx, fixtureAmount)

	// Partition Branch A (height 61A -> 62A): nodeA confirms txA and propagates to stock.
	var txAID string
	nodeA.must(t, "sendrawtransaction", &txAID, hex.EncodeToString(txARaw))
	branchA := mineBlocks(t, nodeA, 2, 1)
	tip62A := branchA[1]
	awaitTip(t, stock, tip62A)
	for _, n := range []*node{nodeA, stock} {
		var utxo *struct {
			Confirmations int
			ScriptPubKey  struct{ Hex string }
		}
		n.must(t, "gettxout", &utxo, txAID, 0, false)
		if utxo == nil || utxo.Confirmations != 2 || utxo.ScriptPubKey.Hex != hex.EncodeToString(destA.program) {
			t.Fatal("Branch A confirmation mismatch before reorg")
		}
	}
	t.Log("partition branch A: 2 AuxPoW blocks confirming txA synced across nodeA and stock")

	// Partition Branch B (height 61B -> 62B -> 63B): isolated nodeB confirms competing double-spend txB.
	var txBID string
	nodeB.must(t, "sendrawtransaction", &txBID, hex.EncodeToString(txBRaw))
	if txAID == txBID {
		t.Fatal("competing double-spends unexpectedly shared txid")
	}
	branchB := mineBlocks(t, nodeB, 3, 1)
	tip63B := branchB[2]
	t.Log("partition branch B: 3 AuxPoW blocks confirming competing double-spend txB mined on nodeB")

	// Heal partition over loopback P2P: stock connects to nodeB -> A <-> stock <-> B.
	// Both stock and nodeA MUST naturally reorg off 2-block Branch A onto 3-block Branch B.
	stock.must(t, "addnode", nil, nodeB.peer, "onetry")
	awaitTip(t, stock, tip63B)
	awaitTip(t, nodeA, tip63B)

	for _, n := range []*node{nodeA, stock, nodeB} {
		var utxoB *struct {
			Confirmations int
			ScriptPubKey  struct{ Hex string }
		}
		n.must(t, "gettxout", &utxoB, txBID, 0, false)
		if utxoB == nil || utxoB.Confirmations != 3 || utxoB.ScriptPubKey.Hex != hex.EncodeToString(destB.program) {
			t.Fatal("winning Branch B UTXO mismatch after deep reorg")
		}
		var utxoA *struct{ Confirmations int }
		n.must(t, "gettxout", &utxoA, txAID, 0, false)
		if utxoA != nil {
			t.Fatal("orphaned Branch A UTXO still present after deep reorg")
		}
		if inPool(t, n, txAID) || inPool(t, n, txBID) {
			t.Fatal("stale conflicting or confirmed tx left in mempool after deep reorg")
		}
	}
	t.Log("healed A <-> stock <-> B: all 3 nodes reorged cleanly from 62A to 63B and evicted conflicting txA")

	// Control: an even heavier 4-block Branch C (61C..64C) built by a stock miner containing
	// an invalid-context dual spend MUST be rejected by upgraded nodeA (no reorg off 63B).
	rogueStock := startCore(t)
	transfer(t, nodeA, rogueStock, history)
	spendBadC := slot0
	spendBadC.destination = destC.program
	txBadCRaw := spendBadC.spend(t, spendBadC.ec, "dogecoin-pq:tx:v3:regtest", fixtureAmount)
	var txBadCID string
	rogueStock.must(t, "sendrawtransaction", &txBadCID, hex.EncodeToString(txBadCRaw))
	branchC := mineBlocks(t, rogueStock, 4, 1)

	// Separate an immediate ConnectBlock rejection from delayed validation
	// of a competing branch. A shorter side chain may be stored without
	// connecting its blocks, so submitblock can return "inconclusive".
	var first struct{ Tx []string }
	rogueStock.must(t, "getblock", &first, branchC[0], 1)
	if !slices.Contains(first.Tx, txBadCID) {
		t.Fatal("control spend not mined in 61C")
	}
	work := func(n *node, hash string) *big.Int {
		t.Helper()
		var h struct{ Chainwork string }
		n.must(t, "getblockheader", &h, hash, true)
		w, ok := new(big.Int).SetString(h.Chainwork, 16)
		if !ok || w.Sign() <= 0 {
			t.Fatal("invalid cumulative chainwork")
		}
		return w
	}
	if work(rogueStock, branchC[3]).Cmp(work(nodeA, tip63B)) <= 0 {
		t.Fatal("control branch must have greater work")
	}
	direct := startNode(t, pqBin, options{pq: true, dual: true})
	transfer(t, nodeA, direct, history)
	var rawFirst, reason string
	rogueStock.must(t, "getblock", &rawFirst, branchC[0], 0)
	direct.must(t, "submitblock", &reason, rawFirst)
	if reason != "bad-pq-signature" {
		t.Fatalf("direct extension: expected bad-pq-signature, got %q", reason)
	}
	awaitTip(t, direct, tip60)
	for _, h := range branchC {
		var raw, result string
		rogueStock.must(t, "getblock", &raw, h, 0)
		nodeA.must(t, "submitblock", &result, raw)
		if result != "inconclusive" && result != "bad-pq-signature" {
			t.Fatalf("unexpected side-branch result %q", result)
		}
		awaitTip(t, nodeA, tip63B)
	}
	// An inconclusive submission alone is never evidence of rejection.
	// Verify receipt of the heavier tip and the failed status of its exact
	// ancestor, then recheck the active UTXO and the original mempool.
	if work(nodeA, branchC[3]).Cmp(work(rogueStock, branchC[3])) != 0 {
		t.Fatal("missing heavier branch tip")
	}
	var duplicate string
	nodeA.must(t, "submitblock", &duplicate, rawFirst)
	if duplicate != "duplicate-invalid" {
		t.Fatalf("61C not marked invalid after more work: %q", duplicate)
	}
	awaitTip(t, nodeA, tip63B)
	checkCoin(t, nodeA, txBID, 0, destB.program, slot0.outputValue/testCoin)
	checkCoin(t, nodeA, txBadCID, 0, nil, 0)
	if inPool(t, nodeA, txBadCID) || inPool(t, nodeA, txAID) || inPool(t, nodeA, txBID) {
		t.Fatal("unexpected mempool state after invalid fork")
	}
	t.Log("61C rejected directly and marked invalid after heavier 64C arrived; 63B and its spend stayed active")
}
