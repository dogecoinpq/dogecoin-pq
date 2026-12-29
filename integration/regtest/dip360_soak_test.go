package regtest

import (
	"crypto/rand"
	"os"
	"testing"
	"time"
)

func durableWallet(t *testing.T) (*node, string) {
	t.Helper()
	bin := os.Getenv("DOGECOIND_NATIVE_WALLET")
	if bin == "" {
		t.Skip("requires wallet-enabled native overlay")
	}
	cfg := options{wallet: true, pq: true, dipVersion: 3, custody: true, hdPayments: true, dipDynamic: true, listen: true}
	empty := startNode(t, bin, cfg)
	expectWalletError(t, empty, -32601, "startdip360scan", 7)
	pass := rand.Text()
	encryptedBackup(t, empty, pass)
	cfg.restore = empty
	cfg.dipPersist = true
	n := startNode(t, bin, cfg)
	n.must(t, "walletpassphrase", nil, pass, 3600)
	n.must(t, "initdip360hd", nil)
	n.must(t, "indexdip360hd", nil, 7)
	return n, pass
}

type nativeScanResult struct {
	State, BestBlock     string
	Height, Disconnected int
	Read                 int    `json:"blocks_read"`
	Restored             int    `json:"blocks_restored"`
	Confirmed            *int64 `json:"confirmed_koinu"`
}

func scanResult(t *testing.T, n *node, id string) nativeScanResult {
	t.Helper()
	var result nativeScanResult
	awaitNode(t, "native async scan", func() bool {
		result = nativeScanResult{}
		n.must(t, "getdip360scan", &result, id)
		if result.State != "complete" && (result.Confirmed != nil || result.BestBlock != "") {
			t.Fatal("partial result")
		}
		return result.State != "running"
	})
	return result
}

// Three independent wallets with only A-B-C P2P links. All transactions and
// blocks cross real sockets. Longer runs use fresh disposable chains as well.
func TestDIP360Soak(t *testing.T) {
	nodes := make([]*node, 3)
	recipients := make([]hdNativeRecipient, 3)
	for i := range nodes {
		nodes[i], _ = durableWallet(t)
		recipients[i] = hdNative(t, nodes[i], 3, 7, 0, 0)
	}
	fundNativeWallet(t, nodes[0], recipients[0].program(t, 3))
	var tip string
	nodes[0].must(t, "getbestblockhash", &tip)
	for i := 1; i < 3; i++ {
		nodes[i].must(t, "addnode", nil, nodes[i-1].peer, "onetry")
		awaitTip(t, nodes[i], tip)
	}
	long := os.Getenv("DOGEPQ_DIP360_SOAK") == "1"
	start := time.Now()
	var rounds int
	var value int64 = 10 * testCoin
	const fee int64 = 2 * testCoin / 100
	for rounds < 3 || long && time.Since(start) < 15*time.Minute {
		roundStart := time.Now()
		from, to := rounds%3, (rounds+1)%3
		target := recipients[to]
		value -= fee
		rows := [][]any{{target.Address, target.ID, value}}
		var p nativePlan
		n := nodes[from]
		n.must(t, "plandip360payment", &p, 7, rows, fee)
		if len(p.Inputs) != 1 || p.Change != 0 {
			t.Fatal("unexpected input or change")
		}
		n.must(t, "reservedip360payment", nil, 7, rows, fee, p.ID, 2)
		var id string
		n.must(t, "senddip360hdpayment", &id, 7, rows, fee, p.ID)
		for _, peer := range nodes {
			awaitNode(t, "soak mempool convergence", func() bool { return inPool(t, peer, id) })
		}
		tip = mineBlocks(t, nodes[(rounds+2)%3], 1, 1)[0]
		handles := make([]string, 3)
		for i, peer := range nodes {
			awaitTip(t, peer, tip)
			peer.must(t, "startdip360scan", &handles[i], 7)
		}
		for i, peer := range nodes {
			s := scanResult(t, peer, handles[i])
			var want int64
			if i == to {
				want = value
			}
			if s.State != "complete" || s.BestBlock != tip || s.Confirmed == nil || *s.Confirmed != want || s.Height != 63+rounds || inPool(t, peer, id) {
				t.Fatalf("round %d peer %d failed convergence: %s height=%d", rounds, i, s.State, s.Height)
			}
		}
		rounds++
		if rounds == 1 || rounds%20 == 0 {
			t.Logf("DIP360 soak progress: rounds=%d elapsed=%s", rounds, time.Since(start).Round(time.Second))
		}
		if long {
			time.Sleep(max(0, 4*time.Second-time.Since(roundStart)))
		}
	}
	t.Logf("DIP360 soak: nodes=3 duration=%s payments=%d blocks=%d async_scans=%d", time.Since(start).Round(time.Millisecond), rounds, rounds, rounds*3)
}
