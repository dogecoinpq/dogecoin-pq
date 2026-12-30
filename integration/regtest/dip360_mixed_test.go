package regtest

import (
	"encoding/hex"
	"os"
	"testing"
	"time"
)

// One ordinary funding transaction followed by two interleaved chains
// of native ML-DSA-44 and ML-DSA-87 spends. Core must mine each pair.
func mixedFork(t *testing.T, height int) forkObservation {
	t.Helper()
	const interval = 512
	if height < interval || height > 1000000 {
		t.Fatal("mixed height")
	}
	bin := os.Getenv("DOGECOIND_PQ")
	if bin == "" {
		t.Skip("requires isolated Core overlay")
	}
	start := time.Now().Unix() - int64(height/5) - 1800
	wallet := startNode(t, bin, options{wallet: true, pq: true, dipVersion: 3})
	wallet.client.Timeout = 3 * time.Minute
	wallet.must(t, "setmocktime", nil, start)
	value := uint64(height/interval+10) * testCoin
	history, coins := fundNativeValue(t, wallet, 3, []byte{1, 2}, value)
	n := startNode(t, bin, options{pq: true, dipVersion: 3, listen: true, bulkIndex: true})
	n.client.Timeout = 3 * time.Minute
	n.must(t, "setmocktime", nil, start)
	transfer(t, wallet, n, history)
	rounds, children := 0, 0
	for at := len(history); at < height; {
		n.must(t, "setmocktime", nil, start+int64(at/5))
		count := min(height-at, 256, interval-at%interval)
		var want []string
		if (at+1)%interval == 0 {
			want = sendMixed(t, n, coins, value)
			value -= testCoin
			// Exercise transient outputs after the first coin flush in CI.
			if height == 16384 && at+1 == 4608 {
				want = append(want, sendMixed(t, n, coins, value)...)
				value -= testCoin
				children++
			}
			rounds++
		} else if (at+count)%interval == 0 {
			count--
		}
		blocks := mineBlocks(t, n, count, 1)
		checkMixed(t, n, blocks[0], want)
		at += count
		if at/100000 != (at-count)/100000 {
			t.Logf("generated %d blocks with %d confirmed native spends", at, 2*(rounds+children))
		}
	}
	n.must(t, "setmocktime", nil, 0)
	var valid bool
	n.must(t, "verifychain", &valid, 4, 288)
	fork := observeFork(t, n)
	if !valid || rounds != height/interval || fork.Height != height || fork.Outputs != height+2 {
		t.Fatal("mixed source mismatch")
	}
	t.Logf("Core checked height %d, %d ML-DSA-44 and %d ML-DSA-87 spends, %d outputs", height, rounds+children, rounds+children, fork.Outputs)
	return fork
}

func sendMixed(t *testing.T, n *node, coins []nativeCoin, value uint64) []string {
	t.Helper()
	var want []string
	for i, c := range coins {
		tx := nativeSpendValue(t, []nativeCoin{c}, value, 1)
		var id string
		n.must(t, "sendrawtransaction", &id, hex.EncodeToString(tx.wire))
		if !chainDigestEqual(id, chainTxID(tx)) {
			t.Fatal("mixed txid")
		}
		want = append(want, id)
		h := hash256(tx.stripped)
		clear(coins[i].point[:])
		copy(coins[i].point[:], h[:])
	}

	return want
}
func checkMixed(t *testing.T, n *node, blockID string, want []string) {
	t.Helper()
	if len(want) > 0 {
		var block struct{ Tx []string }
		n.must(t, "getblock", &block, blockID, 1)
		if len(block.Tx) != 1+len(want) || !chainPool(block.Tx[1:], want) {
			t.Fatal("missing mixed payments")
		}
	}
}
