package regtest

import (
	"encoding/hex"
	"os"
	"slices"
	"testing"
)

// Compare an upgraded node with a stock miner and an RPC-only control. All
// three share the same parent and receive one another's blocks via P2P only.
func TestDualPeerFork(t *testing.T) {
	patched := os.Getenv("DOGECOIND_PQ")
	if patched == "" {
		t.Skip("requires the Regtest overlay")
	}
	up := startNode(t, patched, options{pq: true, dual: true, listen: true})
	stock := startNode(t, os.Getenv("DOGECOIND"), options{listen: true})
	control := startNode(t, patched, options{pq: true, listen: true})
	f, _ := fundDual(t, up)
	mineBlocks(t, up, 18, 0)
	parent := mineBlocks(t, up, 41, 1)[40]
	stock.must(t, "addnode", nil, up.peer, "onetry")
	awaitTip(t, stock, parent)
	control.must(t, "addnode", nil, stock.peer, "onetry")
	awaitTip(t, control, parent)

	wrong := f.spend(t, f.ec, "dogecoin-pq:tx:v3:regtest", fixtureAmount)
	var id string
	stock.must(t, "sendrawtransaction", &id, hex.EncodeToString(wrong))
	fork := mineBlocks(t, stock, 1, 1)[0]
	var b struct{ Tx []string }
	stock.must(t, "getblock", &b, fork, 1)
	if !slices.Contains(b.Tx, id) {
		t.Fatal("control spend missing")
	}
	awaitTip(t, control, fork)
	awaitNode(t, "invalid P2P branch", func() bool {
		var tips []struct{ Hash, Status string }
		up.must(t, "getchaintips", &tips)
		for _, tip := range tips {
			if tip.Hash == fork && tip.Status == "invalid" {
				return true
			}
		}
		return false
	})
	awaitTip(t, up, parent)
	if inPool(t, up, id) {
		t.Fatal("invalid spend entered upgraded mempool")
	}
	t.Log("stock and RPC-only nodes followed the branch; upgraded node marked the exact P2P tip invalid")
	best := mineBlocks(t, up, 2, 1)[1]
	awaitTip(t, stock, best)
	awaitTip(t, control, best)
	t.Log("all peers converged after two valid AuxPoW blocks")
}
