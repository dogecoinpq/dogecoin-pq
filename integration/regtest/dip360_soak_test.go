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
	Reused               int     `json:"history_reused"`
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
		if result.State != "complete" && (result.Reused != 0 || result.Width != 0 || result.Balances != nil || result.Confirmed != nil || result.BestBlock != "") {
			t.Fatal("partial result")
		}
		return result.State != "running"
	})
	return result
}

// Three independent wallets with only A-B-C P2P links. All transactions and
// blocks cross real sockets. Longer runs use fresh disposable chains as well.
func TestDIP360Soak(t *testing.T) {
	mode := os.Getenv("DOGEPQ_DIP360_SOAK")
	deep := mode == "deep-hour" || mode == "deep-smoke"
	smoke := mode == "fork-smoke" || mode == "deep-smoke"
	forkDepth := 1
	pace := 4 * time.Second
	if deep {
		forkDepth = 12
		// Bound fee consumption on the disposable 10-coin chain.
		pace = 10 * time.Second
	}
	nodes := make([]*node, 3)
	accounts := []int{7, 8, 9}
	var recipients [3][3]hdNativeRecipient
	var passes [3]string
	for i := range nodes {
		n, pass := durableWallet(t)
		nodes[i] = n
		passes[i] = pass
		if mode == "deep-hour" {
			n.must(t, "walletpassphrase", nil, pass, 7200)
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
	faults := mode == "faults"
	forks := mode == "forks" || deep || smoke
	height := 62
	var recoveries, branchScans int
	var duration time.Duration
	switch mode {
	case "deep-hour":
		duration = time.Hour
	case "forks":
		duration = 30 * time.Minute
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
		n.must(t, "plandip360payment", &quote, account, [][]any{{target.Address, target.ID, value / 3}}, price)
		// Requote at the observed floor. Deep runs send two distinct
		// outputs to the next wallet, then spend both on the next hop.
		inputs, outputs := 1, 1
		policy := price
		if deep {
			outputs = 2
			if rounds > 0 {
				inputs = 2
			}
			policy = map[string]any{"max_fee_koinu": testCoin, "selection": "shuffled_batch"}
		}
		vsize := int64(10 + 41*inputs + 43*outputs + (2+3742*inputs+3)/4)
		fee := (quote.Rate*vsize + 999) / 1000
		value -= fee
		rows := [][]any{{target.Address, target.ID, value}}
		if deep {
			second := hdNative(t, nodes[to], 3, accounts[dest], 0, 1)
			rows[0][2] = value / 2
			rows = append(rows, []any{second.Address, second.ID, value - value/2})
		}
		var p pricedNative
		n.must(t, "plandip360payment", &p, account, rows, policy)
		if len(p.Inputs) != inputs || p.Change != 0 || p.VSize != vsize || p.Fee != fee || fee <= 0 {
			t.Fatal("unexpected input, fee or change")
		}
		n.must(t, "reservedip360payment", nil, account, rows, policy, p.ID, 2)
		var id string
		n.must(t, "senddip360hdpayment", &id, account, rows, policy, p.ID)
		for _, peer := range nodes {
			awaitNode(t, "soak mempool convergence", func() bool { return inPool(t, peer, id) })
		}
		fork := forks && (rounds%20 == 0 || smoke)
		loser := -1
		if fork || faults && rounds%20 == 0 {
			// Partition after admission. A and C cannot exchange blocks while
			// B, the only bridge, is offline.
			b := nodes[1]
			b.must(t, "setnetworkactive", nil, false)
			for _, peer := range nodes {
				awaitNode(t, "isolated peer", func() bool {
					var count int
					peer.must(t, "getconnectioncount", &count)
					return count == 0
				})
			}
			if fork {
				// B remains at the common ancestor. Both endpoints mine the
				// payment with different coinbases. Rotate the process lost.
				winner := 2 * (recoveries % 2)
				loser = 2 - winner
				long := mineBlocks(t, nodes[winner], forkDepth+1, 1)
				var address string
				var short []string
				nodes[loser].must(t, "getnewaddress", &address)
				nodes[loser].must(t, "generatetoaddress", &short, forkDepth, address, 1000000, 1)
				var ancestor string
				b.must(t, "getbestblockhash", &ancestor)
				if ancestor != tip || len(short) != forkDepth || short[0] == long[0] || inPool(t, nodes[loser], id) || inPool(t, nodes[winner], id) {
					t.Fatal("missing competing payment branches")
				}
				for _, branch := range []struct {
					peer *node
					hash string
				}{{nodes[winner], long[0]}, {nodes[loser], short[0]}} {
					var block struct{ Tx []string }
					branch.peer.must(t, "getblock", &block, branch.hash)
					if !slices.Contains(block.Tx, id) {
						t.Fatal("payment missing from competing block")
					}
				}
				tip = long[forkDepth]
				victim := recoveries % 3
				depth := height
				switch victim {
				case winner:
					depth += forkDepth + 1
				case loser:
					depth += forkDepth
				}
				old := nodes[victim]
				restarted := restartWallet(t, old, depth, false)
				restarted = restartWallet(t, restarted, depth, true)
				restarted.peer = old.peer
				restarted.must(t, "walletpassphrase", nil, passes[victim], 7200)
				nodes[victim] = restarted
				var handle string
				nodes[loser].must(t, "startdip360scan", &handle, accounts)
				local := scanResult(t, nodes[loser], handle)
				branchScans++
				if local.State != "complete" || local.Height != height+forkDepth || local.BestBlock != short[forkDepth-1] {
					t.Fatal("short branch not indexed")
				}
				b = nodes[1]
				if victim != 1 {
					b.must(t, "setnetworkactive", nil, true)
				}
				b.must(t, "addnode", nil, nodes[winner].peer, "onetry")
				awaitTip(t, b, tip)
				nodes[loser].must(t, "addnode", nil, b.peer, "onetry")
				awaitTip(t, nodes[loser], tip)
				height += forkDepth
			} else {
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
				b = restartWallet(t, b, height, false)
				b = restartWallet(t, b, height, true)
				b.peer = address
				b.must(t, "walletpassphrase", nil, passes[1], 3600)
				nodes[1] = b
				b.must(t, "addnode", nil, nodes[0].peer, "onetry")
				awaitTip(t, b, tip)
				nodes[2].must(t, "addnode", nil, b.peer, "onetry")
				awaitTip(t, nodes[2], tip)
			}
			recoveries++
		} else {
			tip = mineBlocks(t, nodes[(rounds+2)%3], 1, 1)[0]
		}
		height++
		handles := make([]string, 3)
		for i, peer := range nodes {
			awaitTip(t, peer, tip)
			if !fork && rounds%40 == 39 && i == rounds/40%3 {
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
			if i == loser && (s.Disconnected != forkDepth || s.Reused != height-forkDepth-1) {
				t.Fatal("stale branch retained", s.Disconnected, s.Reused)
			}
			if s.State != "complete" || s.Width != 3 || s.BestBlock != tip || s.Confirmed != nil || !slices.Equal(s.Balances, want) || s.Height != height || inPool(t, peer, id) {
				t.Fatalf("round %d peer %d failed convergence: %s height=%d", rounds, i, s.State, s.Height)
			}
		}
		if fork {
			t.Logf("fork recovery %d at payment %d: restarted peer %d, peer %d disconnected %d and reused %d, balances agree", recoveries, rounds+1, (recoveries-1)%3, loser, forkDepth, height-forkDepth-1)
		} else if faults && rounds%20 == 0 {
			t.Logf("bridge recovery %d at payment %d: isolated, restarted, reconnected, all balances agree", recoveries, rounds+1)
		}
		rounds++
		if rounds == 1 || rounds%20 == 0 {
			t.Logf("DIP360 soak progress: rounds=%d elapsed=%s", rounds, time.Since(start).Round(time.Second))
		}
		if duration > 0 {
			time.Sleep(max(0, pace-time.Since(roundStart)))
		}
	}
	if (faults || forks && !smoke) && recoveries != (rounds+19)/20 || smoke && recoveries != 3 {
		t.Fatal("missed fault recovery")
	}
	t.Logf("DIP360 soak: nodes=3 duration=%s payments=%d blocks=%d async_scans=%d balance_checks=%d recoveries=%d", time.Since(start).Round(time.Millisecond), rounds, height-62, rounds*3+branchScans, rounds*9, recoveries)
}
