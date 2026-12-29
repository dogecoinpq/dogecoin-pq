package regtest

import (
	"crypto/rand"
	"os"
	"slices"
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
	Width                int     `json:"match_width"`
	Read                 int     `json:"blocks_read"`
	Restored             int     `json:"blocks_restored"`
	Balances             []int64 `json:"balances_koinu"`
	Confirmed            *int64  `json:"confirmed_koinu"`
}

func scanResult(t *testing.T, n *node, id string) nativeScanResult {
	t.Helper()
	var result nativeScanResult
	awaitNode(t, "native async scan", func() bool {
		result = nativeScanResult{}
		n.must(t, "getdip360scan", &result, id)
		if result.State != "complete" && (result.Width != 0 || result.Balances != nil || result.Confirmed != nil || result.BestBlock != "") {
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
	accounts := []int{7, 8, 9}
	var recipients [3][3]hdNativeRecipient
	var bridgePass string
	for i := range nodes {
		n, pass := durableWallet(t)
		nodes[i] = n
		if i == 1 {
			bridgePass = pass
		}
		for j, account := range accounts {
			if j > 0 {
				nodes[i].must(t, "indexdip360hd", nil, account)
			}
			recipients[i][j] = hdNative(t, nodes[i], 3, account, 0, 0)
		}
	}
	fundNativeWallet(t, nodes[0], recipients[0][0].program(t, 3))
	var tip string
	nodes[0].must(t, "getbestblockhash", &tip)
	for i := 1; i < 3; i++ {
		nodes[i].must(t, "addnode", nil, nodes[i-1].peer, "onetry")
		awaitTip(t, nodes[i], tip)
	}
	faults := os.Getenv("DOGEPQ_DIP360_SOAK") == "faults"
	var recoveries int
	var duration time.Duration
	switch os.Getenv("DOGEPQ_DIP360_SOAK") {
	case "1", "faults":
		duration = 15 * time.Minute
	case "extended":
		duration = 20 * time.Minute
	}
	price := map[string]any{"max_fee_koinu": testCoin, "selection": "fewest_inputs"}
	start := time.Now()
	var rounds int
	var value int64 = 10 * testCoin

	for rounds < 3 || time.Since(start) < duration {
		roundStart := time.Now()
		from, to := rounds%3, (rounds+1)%3
		account := accounts[(rounds/3)%3]
		dest := (rounds + 1) / 3 % 3
		target := recipients[to][dest]
		n := nodes[from]
		var quote pricedNative
		n.must(t, "plandip360payment", &quote, account, [][]any{{target.Address, target.ID, value / 2}}, price)
		// Requote with one output and no change at the observed floor.
		fee := (quote.Rate*1030 + 999) / 1000
		value -= fee
		rows := [][]any{{target.Address, target.ID, value}}
		var p pricedNative
		n.must(t, "plandip360payment", &p, account, rows, price)
		if len(p.Inputs) != 1 || p.Change != 0 || p.VSize != 1030 || p.Fee != fee || fee <= 0 {
			t.Fatal("unexpected input or change")
		}
		n.must(t, "reservedip360payment", nil, account, rows, price, p.ID, 2)
		var id string
		n.must(t, "senddip360hdpayment", &id, account, rows, price, p.ID)
		for _, peer := range nodes {
			awaitNode(t, "soak mempool convergence", func() bool { return inPool(t, peer, id) })
		}
		if faults && rounds%20 == 0 {
			// Partition after admission. A mines the transaction while
			// neither other node can receive the block. B is the only bridge.
			b := nodes[1]
			b.must(t, "setnetworkactive", nil, false)
			for _, peer := range nodes {
				awaitNode(t, "isolated peer", func() bool {
					var count int
					peer.must(t, "getconnectioncount", &count)
					return count == 0
				})
			}
			previous := tip
			tip = mineBlocks(t, nodes[0], 1, 1)[0]
			for _, peer := range nodes[1:] {
				var local string
				peer.must(t, "getbestblockhash", &local)
				if local != previous {
					t.Fatal("partition did not isolate block")
				}
			}
			address := b.peer
			// Pin the last durable height first, then force a process exit.
			b = restartWallet(t, b, 62+rounds, false)
			b = restartWallet(t, b, 62+rounds, true)
			b.peer = address
			b.must(t, "walletpassphrase", nil, bridgePass, 3600)
			nodes[1] = b
			b.must(t, "addnode", nil, nodes[0].peer, "onetry")
			awaitTip(t, b, tip)
			nodes[2].must(t, "addnode", nil, b.peer, "onetry")
			awaitTip(t, nodes[2], tip)
			recoveries++
		} else {
			tip = mineBlocks(t, nodes[(rounds+2)%3], 1, 1)[0]
		}
		handles := make([]string, 3)
		for i, peer := range nodes {
			awaitTip(t, peer, tip)
			if rounds%40 == 39 && i == rounds/40%3 {
				peer.must(t, "cleardip360blocks", nil)
			}
			peer.must(t, "startdip360scan", &handles[i], accounts)
		}
		for i, peer := range nodes {
			s := scanResult(t, peer, handles[i])
			want := make([]int64, 3)
			if i == to {
				want[dest] = value
			}
			if s.State != "complete" || s.Width != 3 || s.BestBlock != tip || s.Confirmed != nil || !slices.Equal(s.Balances, want) || s.Height != 63+rounds || inPool(t, peer, id) {
				t.Fatalf("round %d peer %d failed convergence: %s height=%d", rounds, i, s.State, s.Height)
			}
		}
		if faults && rounds%20 == 0 {
			t.Logf("bridge recovery %d at payment %d: isolated, restarted, reconnected, all balances agree", recoveries, rounds+1)
		}
		rounds++
		if rounds == 1 || rounds%20 == 0 {
			t.Logf("DIP360 soak progress: rounds=%d elapsed=%s", rounds, time.Since(start).Round(time.Second))
		}
		if duration > 0 {
			time.Sleep(max(0, 4*time.Second-time.Since(roundStart)))
		}
	}
	if faults && recoveries != (rounds+19)/20 {
		t.Fatal("missed bridge recovery")
	}
	t.Logf("DIP360 soak: nodes=3 duration=%s payments=%d blocks=%d async_scans=%d balance_checks=%d recoveries=%d", time.Since(start).Round(time.Millisecond), rounds, rounds, rounds*3, rounds*9, recoveries)
}
