package regtest

import (
	"math/big"
	"net/netip"
	"os"
	"testing"
	"time"
)

// RPC observations are only used by the controller. The peer receives
// just a loopback port and must derive all other fields independently.
type forkObservation struct {
	Port                   uint16
	Height, Outputs        int
	First, Tip, UTXO, Work string
}

func observeFork(t *testing.T, n *node) forkObservation {
	t.Helper()
	addr := netip.MustParseAddrPort(n.peer)
	if !addr.Addr().IsLoopback() {
		t.Fatal("non-loopback fork source")
	}
	var stats struct {
		Height, Txouts int
		BestBlock      string
		Hash           string `json:"hash_serialized"`
	}
	var info struct{ Chain, Chainwork string }
	var first string
	n.must(t, "getblockchaininfo", &info)
	n.must(t, "gettxoutsetinfo", &stats)
	n.must(t, "getblockhash", &first, 1)
	work, ok := new(big.Int).SetString(info.Chainwork, 16)
	if !ok || info.Chain != "regtest" {
		t.Fatal("unexpected chain")
	}
	return forkObservation{addr.Port(), stats.Height, stats.Txouts, first, stats.BestBlock, stats.Hash, work.Text(16)}
}

// Generate independent fixed-target branches. No shared post-genesis
// block or reward address can mask a stale native coin set.
func makeForkPair(t *testing.T, depth int) [2]forkObservation {
	t.Helper()
	bin := os.Getenv("DOGECOIND_PQ")
	opts := options{pq: true, dipVersion: 3, listen: true, bulkIndex: true}
	nodes := [2]*node{startNode(t, bin, opts), startNode(t, bin, opts)}
	var pair [2]forkObservation
	start := time.Now().Unix() - int64(depth/5) - 1800
	ok := t.Run("forks", func(t *testing.T) {
		for i, name := range []string{"original", "replacement"} {
			i := i
			t.Run(name, func(t *testing.T) {
				t.Parallel()
				n := nodes[i]
				n.client.Timeout = 3 * time.Minute
				address := blockRewardDestination
				if i == 1 {
					address = "mk2QpYatsKicvFVuTAQLBryyccRXMUaGHP"
				}
				for height := 0; height < depth+i; {
					n.must(t, "setmocktime", nil, start+int64(height/5+i*60))
					count, aux := min(256, depth+i-height), 1
					if height == 0 {
						count, aux = 19, 0
					}
					var ids []string
					n.must(t, "generatetoaddress", &ids, count, address, 1000000, aux)
					if len(ids) != count {
						t.Fatal("incomplete branch")
					}
					height += count
					if height/100000 != (height-count)/100000 {
						t.Logf("generated %d blocks", height)
					}
				}
				n.must(t, "setmocktime", nil, 0)
				var verified bool
				n.must(t, "verifychain", &verified, 4, 288)
				pair[i] = observeFork(t, n)
				if !verified || pair[i].Height != depth+i || pair[i].Outputs != depth+i {
					t.Fatal("invalid fixture")
				}
			})
		}
	})
	if !ok || chainDigestEqual(pair[0].First, pair[1].First) {
		t.Fatal("expected distinct first blocks")
	}
	return pair
}
