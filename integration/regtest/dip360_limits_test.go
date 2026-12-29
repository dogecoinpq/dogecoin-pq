package regtest

import (
	"bytes"
	"encoding/hex"
	"os"
	"testing"
)

func TestDIP360BlockDimensions(t *testing.T) {
	bin := os.Getenv("DOGECOIND_PQ")
	if bin == "" {
		t.Skip("requires native Core")
	}
	n := startNode(t, bin, options{pq: true, dipVersion: 3, dipLimits: true, wallet: true, listen: true})
	history, coins := fundNativeSchemes(t, n, 3, []byte{1, 1, 1, 1, 1, 1, 1, 1, 1, 2, 2, 2, 2, 2, 3, 1, 1, 1, 1, 1, 1, 1, 1, 1})
	tip := history[len(history)-1]
	var raw string
	n.must(t, "getblock", &raw, tip, 0)
	parent, err := hex.DecodeString(raw)
	if err != nil {
		t.Fatal(err)
	}
	baseline := startNode(t, bin, options{pq: true, dipVersion: 3})
	rejectProfile(t, n, baseline)
	transfer(t, n, baseline, history)
	spend := func(coins []nativeCoin) nativeTx {
		return nativeSpend(t, coins, bytes.Repeat([]byte{1}, len(coins))...)
	}
	singles := make([]nativeTx, len(coins))
	for i := range coins {
		singles[i] = spend(coins[i : i+1])
	}
	const over = "bad-dip360-block-budget"
	// Every rejected proposal below exceeds exactly one dimension. The
	// original node must accept the three newly constrained workloads.
	probe := func(name string, txs []nativeTx, want, old any) {
		t.Helper()
		b := hex.EncodeToString(nativeBlock(t, parent, txs))
		nativeProposal(t, baseline, b, old)
		nativeProposal(t, n, b, want)
		if want != nil {
			var got any
			n.must(t, "submitblock", &got, b)
			if got != want {
				t.Fatalf("%s submission: %v", name, got)
			}
			awaitTip(t, n, tip)
		}
		t.Logf("DIP360 dimensions %s: original=%v limited=%v", name, old, want)
	}
	probe("six transactions", singles[:6], nil, nil)
	probe("seven transactions", singles[:7], over, nil)
	probe("eight inputs", []nativeTx{spend(coins[:8])}, nil, nil)
	nine := spend(coins[:9])
	// The witness serialization delta also contains a two-byte marker/flag.
	if len(nine.wire)-len(nine.stripped)-2 != 33678 {
		t.Fatal("unexpected ML-DSA-44 stack size")
	}
	probe("nine inputs, 33678 bytes, 27 units", []nativeTx{nine}, over, nil)
	probe("nine inputs across two transactions", []nativeTx{spend(coins[:4]), spend(coins[4:9])}, over, nil)
	rejectSpend(t, n, nine.wire, "bad-dip360-format-or-budget")
	heavy := spend(coins[9:14])
	if len(heavy.wire)-len(heavy.stripped)-2 != 36145 {
		t.Fatal("unexpected ML-DSA-87 stack size")
	}
	probe("five inputs, 36145 bytes, 25 units", []nativeTx{heavy}, over, nil)
	rejectSpend(t, n, heavy.wire, "bad-dip360-format-or-budget")
	probe("five independent ML-DSA-87 spends", singles[9:14], over, nil)
	probe("seven ML-DSA-44 and one ML-DSA-87", []nativeTx{spend(coins[:7]), singles[9]}, nil, nil)
	probe("28 units", []nativeTx{singles[0], singles[9], singles[14]}, nil, nil)
	probe("29 units", []nativeTx{singles[0], singles[1], singles[2], singles[14]}, over, over)
	// A second enforcing node must negotiate and follow the mined blocks.
	follower := startNode(t, bin, options{pq: true, dipVersion: 3, dipLimits: true})
	follower.must(t, "addnode", nil, n.peer, "onetry")
	awaitTip(t, follower, tip)
	mine := func(spends []nativeTx, counts ...int) {
		t.Helper()
		pending := map[string]bool{}
		for _, tx := range spends {
			var id string
			n.must(t, "sendrawtransaction", &id, hex.EncodeToString(tx.wire))
			pending[id] = true
		}
		for _, want := range counts {
			hash := mineBlocks(t, n, 1, 1)[0]
			awaitTip(t, follower, hash)
			var block struct{ Tx []string }
			n.must(t, "getblock", &block, hash, 1)
			if len(block.Tx) != want+1 {
				t.Fatalf("mined %d, want %d", len(block.Tx)-1, want)
			}
			for _, id := range block.Tx[1:] {
				if !pending[id] {
					t.Fatal("unexpected or repeated spend")
				}
				delete(pending, id)
			}
			for id := range pending {
				if !inPool(t, n, id) {
					t.Fatal("lost deferred spend")
				}
			}
		}
		if len(pending) != 0 {
			t.Fatal("unmined spends")
		}
	}
	mine(singles[:7], 6, 1)
	mine(singles[9:14], 4, 1)
	mine([]nativeTx{spend(coins[15:19]), spend(coins[19:24])}, 1, 1)
	t.Log("DIP360 dimensions miner: 6+1 by transaction count, 4+1 by stack bytes, 1+1 by input count, enforcing peer matched")
}
