package regtest

import (
	"encoding/hex"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"testing"
	"time"
)

// Each rejected peer sends a real version to an otherwise idle listener.
// Wait for inbound bytes as well as disconnect, so a failed dial cannot pass.
func rejectProfile(t *testing.T, listener, peer *node) {
	t.Helper()
	received := func() int64 {
		var totals struct{ TotalBytesRecv int64 }
		listener.must(t, "getnettotals", &totals)
		return totals.TotalBytesRecv
	}
	before := received()
	peer.must(t, "addnode", nil, listener.peer, "onetry")
	awaitNode(t, "incompatible version exchange", func() bool {
		if received() <= before {
			return false
		}
		var count int
		listener.must(t, "getconnectioncount", &count)
		if count != 0 {
			return false
		}
		peer.must(t, "getconnectioncount", &count)
		return count == 0
	})
}

func nativeProposal(t *testing.T, n *node, raw string, want any) {
	t.Helper()
	var result any
	n.must(t, "getblocktemplate", &result, map[string]string{"mode": "proposal", "data": raw})
	if result != want {
		t.Fatalf("proposal got %v, want %v", result, want)
	}
}

func TestDIP360PeerRelay(t *testing.T) {
	bin, stockBin := os.Getenv("DOGECOIND_PQ"), os.Getenv("DOGECOIND")
	if bin == "" || stockBin == "" {
		t.Skip("requires stock and native Core")
	}
	a := startNode(t, bin, options{pq: true, dipVersion: 3, listen: true, wallet: true})
	history, coins := nativeFunding(t, a, 3)
	tip := history[len(history)-1]
	stock := startNode(t, stockBin, options{})
	rejectProfile(t, a, stock)
	rejectProfile(t, a, startNode(t, bin, options{pq: true, dipVersion: 2}))
	// B serves stripped RPC bytes for the legacy control only. Its P2P
	// connections still carry full witness data. No RPC injection at B or C.
	b := startNode(t, bin, options{pq: true, dipVersion: 3, listen: true, strippedRPC: true})
	c := startNode(t, bin, options{pq: true, dipVersion: 3})
	b.must(t, "addnode", nil, a.peer, "onetry")
	awaitTip(t, b, tip)
	c.must(t, "addnode", nil, b.peer, "onetry")
	awaitTip(t, c, tip)
	var peers []struct{ Services string }
	b.must(t, "getpeerinfo", &peers)
	if len(peers) != 2 {
		t.Fatal("missing middle peer connections")
	}
	for _, p := range peers {
		bits, err := strconv.ParseUint(p.Services, 16, 64)
		if err != nil || bits&(3<<24|8) != 1<<25|8 {
			t.Fatal("missing v3 witness service")
		}
	}
	tx := nativeSpend(t, coins[:3], 1, 0x82, 0x83)
	raw := hex.EncodeToString(tx.wire)
	var id string
	a.must(t, "sendrawtransaction", &id, raw)
	awaitNode(t, "native two-hop relay", func() bool { return inPool(t, b, id) && inPool(t, c, id) })
	var full, stripped string
	c.must(t, "getrawtransaction", &full, id)
	b.must(t, "getrawtransaction", &stripped, id)
	if full != raw || stripped != hex.EncodeToString(tx.stripped) {
		t.Fatal("wrong relayed transaction bytes")
	}
	mined := mineBlocks(t, c, 1, 1)[0]
	awaitTip(t, b, mined)
	awaitTip(t, a, mined)
	a.must(t, "getblock", &full, mined, 0)
	b.must(t, "getblock", &stripped, mined, 0)
	var original string
	c.must(t, "getblock", &original, mined, 0)
	if original != full || len(stripped) >= len(full) {
		t.Fatal("wrong relayed block bytes")
	}
	for _, n := range []*node{a, b, c} {
		if inPool(t, n, id) {
			t.Fatal("stale pool entry")
		}
		checkCoin(t, n, id, 0, coins[0].script, 9)
	}
	t.Log("DIP360 A-B-C: exact native transaction and reverse AuxPoW block relayed, identical confirmed output")
	// The stock node can track the stripped chain but cannot validate its
	// native proofs. Neither a matching txid nor a matching tip proves support.
	transfer(t, b, stock, history)
	rejectSpend(t, stock, tx.wire, "no-witness-yet")
	nativeProposal(t, stock, full, "unexpected-witness")
	transfer(t, b, stock, []string{mined})
	checkCoin(t, stock, id, 0, coins[0].script, 9)
	t.Log("DIP360 stock and v2 peers isolated; stock rejected full proposal but accepted stripped block via RPC")
}

// Proposal mode calls Core's block validity path without mutating the tip.
// These are end-to-end loopback samples including decoding and RPC overhead.
// Interleave equal sample counts. Neither elapsed time nor CPU identity
// enters the validity decision.
func TestDIP360ProposalCosts(t *testing.T) {
	bin := os.Getenv("DOGECOIND_PQ")
	if bin == "" {
		t.Skip("requires native Core")
	}
	n := startNode(t, bin, options{pq: true, dipVersion: 3, wallet: true, benchLog: true})
	history, coins := nativeFunding(t, n, 3)
	tip := history[len(history)-1]
	var raw string
	n.must(t, "getblock", &raw, tip, 0)
	header, err := hex.DecodeString(raw)
	if err != nil {
		t.Fatal(err)
	}
	var txs []nativeTx
	for i := range coins {
		txs = append(txs, nativeSpend(t, coins[i:i+1], 1))
	}
	eight := append(slices.Clone(txs[:1]), txs[3:]...)
	cases := []struct {
		name   string
		units  int
		spends []nativeTx
	}{
		{"baseline", 0, nil}, {"ml44", 3, txs[:1]}, {"ml87", 5, txs[1:2]}, {"slh128s", 20, txs[2:3]},
		{"eight44", 24, eight}, {"mixed", 28, txs[:3]}, {"over", 29, append(slices.Clone(eight), txs[1])},
	}
	data := make([]string, len(cases))
	times := make([][]time.Duration, len(cases))
	for i, row := range cases {
		data[i] = hex.EncodeToString(nativeBlock(t, header, row.spends))
	}
	// Read only new Verify timings from this node's private bench log.
	// Core 1.14.9 times the transaction loop through the script queue wait.
	log, err := os.Open(filepath.Join(filepath.Dir(n.walletFile), "debug.log"))
	if err != nil {
		t.Fatal("missing benchmark log")
	}
	defer log.Close()
	if _, err = log.Seek(0, io.SeekEnd); err != nil {
		t.Fatal("cannot position benchmark log")
	}
	line := regexp.MustCompile(`- Verify ([0-9]+) txins: ([0-9.]+)ms`)
	verify := make([][]float64, len(cases))
	for pass := 0; pass <= 11; pass++ {
		for j := range cases {
			i := (pass + j) % len(cases)
			var want any
			if cases[i].units > 28 {
				want = "bad-dip360-block-budget"
			}
			start := time.Now()
			nativeProposal(t, n, data[i], want)
			elapsed := time.Since(start)
			delta, err := io.ReadAll(io.LimitReader(log, 65536))
			if err != nil || len(delta) >= 65536 {
				t.Fatal("invalid benchmark record")
			}
			matches := line.FindAllSubmatch(delta, -1)
			if want == nil {
				if len(matches) != 1 || string(matches[0][1]) != strconv.Itoa(len(cases[i].spends)) {
					t.Fatal("missing or ambiguous Core Verify interval")
				}
				ms, err := strconv.ParseFloat(string(matches[0][2]), 64)
				if err != nil {
					t.Fatal("invalid Core Verify duration")
				}
				if pass > 0 {
					verify[i] = append(verify[i], ms)
				}
			} else if len(matches) != 0 {
				t.Fatal("over-budget proposal reached Verify")
			}
			if pass > 0 {
				times[i] = append(times[i], elapsed)
			}
		}
	}
	awaitTip(t, n, tip)
	for i, row := range cases {
		slices.Sort(times[i])
		t.Logf("DIP360 proposal=%s units=%d bytes=%d samples=11 rpc_median_us=%d rpc_max_us=%d", row.name, row.units, len(data[i])/2, times[i][5].Microseconds(), times[i][10].Microseconds())
		if len(verify[i]) != 0 {
			slices.Sort(verify[i])
			t.Logf("DIP360 core=%s verify_median_ms=%.2f verify_max_ms=%.2f", row.name, verify[i][5], verify[i][10])
		}
	}
}
