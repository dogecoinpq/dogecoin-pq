//go:build darwin || linux

package regtest

import (
	"os"
	"testing"
	"time"
)

// Spread the dense windows across the entire chain, including its tip.
// The standard v3 profile carries six independent, linked payment chains.
func burstFork(t *testing.T, height, windows, width int) forkObservation {
	t.Helper()
	return buildBurst(t, burstNode(t), height, windows, width)
}

func burstNode(t *testing.T) *node {
	t.Helper()
	bin := os.Getenv("DOGECOIND_PQ")
	if bin == "" {
		t.Skip("requires isolated Core overlay")
	}
	n := startNode(t, bin, options{pq: true, dipVersion: 3, bulkIndex: true, listen: true})
	n.client.Timeout = 5 * time.Minute
	return n
}

func buildBurst(t *testing.T, n *node, height, windows, width int) forkObservation {
	t.Helper()
	if height < 16384 || height > 1000000 || windows < 1 || windows > 16 || height%windows != 0 || width < 1 || width > 1024 || width >= height/windows-62 {
		t.Fatal("invalid burst schedule")
	}
	bin := os.Getenv("DOGECOIND_PQ")
	start := time.Now().Unix() - int64(height/5) - 1800
	seed := startNode(t, bin, options{wallet: true, pq: true, dipVersion: 3})
	seed.client.Timeout = 3 * time.Minute
	seed.must(t, "setmocktime", nil, start)
	value := uint64(windows*width+10) * testCoin
	history, coins := fundNativeValue(t, seed, 3, []byte{1, 2, 1, 2, 1, 2}, value)
	n.must(t, "setmocktime", nil, start)
	transfer(t, seed, n, history)
	at := len(history)
	for window := 1; window <= windows; window++ {
		last := window * (height / windows)
		for at < last-width {
			n.must(t, "setmocktime", nil, start+int64(at/5))
			size := min(256, last-width-at)
			mineBlocks(t, n, size, 1)
			at += size
		}
		n.must(t, "setmocktime", nil, start+int64(at/5))
		for at < last {
			want := sendMixed(t, n, coins, value)
			value -= testCoin
			id := mineBlocks(t, n, 1, 1)[0]
			checkMixed(t, n, id, want)
			at++
		}
		var valid bool
		n.must(t, "verifychain", &valid, 4, width)
		if !valid {
			t.Fatal("dense window verification")
		}
		t.Logf("Core verified window %d through %d, %d dense blocks, %d confirmed payments", window, at, window*width, window*width*len(coins))
	}
	n.must(t, "setmocktime", nil, 0)
	fork := observeFork(t, n)
	if fork.Height != height || fork.Outputs != height+len(coins) || value != 10*testCoin {
		t.Fatal("burst source mismatch")
	}
	t.Logf("Core height %d, %d ML-DSA-44 and %d ML-DSA-87 payments, %d live outputs", height, 3*windows*width, 3*windows*width, fork.Outputs)
	return fork
}

// Publish only fully checked extensions. The controller retains the latest
// independent receipt outside the node's private directory across SIGKILL.
func runBursts(t *testing.T, fork forkObservation) {
	t.Helper()
	c := startStreamBudget(t, 420*time.Minute, "384MiB")
	step := 8
	if fork.Height == 1000000 {
		step = 256
	}
	base := c.ask(t, chainCommand{Op: "status"})
	if base.Height != 0 {
		t.Fatal("expected empty follower")
	}
	for i, count := range []int{fork.Height - 2*step, step, step} {
		r := c.ask(t, chainCommand{Op: "advance", Port: fork.Port, Limit: count})
		if r.Height != base.Height+count || r.Epoch != base.Epoch+1 || r.Downloaded != count || r.Written != count ||
			r.Detached != 0 || r.Paused || r.Replayed != 0 || !r.Disk || r.Resident != 0 || r.Pages != (count+1999)/2000 ||
			r.Reused != 0 || r.Continued != 0 || chainDigestEqual(r.Receipt, base.Receipt) {
			t.Fatalf("advance %d: height %d, headers %d pages, downloaded %d, written %d, replayed %d", i, r.Height, r.Pages, r.Downloaded, r.Written, r.Replayed)
		}
		if i == 0 && (r.Window != 256 || r.PeakDirty < 4096 || r.PeakDirty > 4109 || r.Drains < count/4096) {
			t.Fatalf("window %d, dirty %d, drains %d", r.Window, r.PeakDirty, r.Drains)
		}
		t.Logf("committed height %d, %d new bodies, %d writes, %d pages, peak dirty %d, %d flushes", r.Height, r.Downloaded, r.Written, r.Pages, r.PeakDirty, r.Drains)
		c.restart(t)
		base = c.state
	}
	tip := c.ask(t, chainCommand{Op: "advance", Port: fork.Port, Limit: step})
	if tip.Downloaded != 0 || tip.Written != 0 || tip.Epoch != base.Epoch || !chainDigestEqual(tip.Receipt, base.Receipt) {
		t.Fatal("caught-up advance changed state")
	}
	c.match(t, fork)
	t.Logf("Core work, tip and UTXO match at %d after three forced restarts without replay", fork.Height)
}

func TestDIP360DogeGoBursts(t *testing.T) {
	if os.Getenv("DIP360_CHAIN_NODE") == "" {
		t.Skip("requires isolated Regtest node")
	}
	if os.Getenv("DIP360_BURST_MILLION") == "1" {
		runBursts(t, burstFork(t, 1000000, 8, 1024))
		return
	}
	runBursts(t, burstFork(t, 16384, 4, 16))
}

// Keep both independent sources alive beyond their parallel builders.
// The extra block gives the replacement strictly more work.
func burstPair(t *testing.T, height, windows, width int) [2]forkObservation {
	t.Helper()
	nodes := [2]*node{burstNode(t), burstNode(t)}
	var pair [2]forkObservation
	if !t.Run("branches", func(t *testing.T) {
		for i, name := range []string{"original", "replacement"} {
			t.Run(name, func(t *testing.T) {
				t.Parallel()
				pair[i] = buildBurst(t, nodes[i], height, windows, width)
			})
		}
	}) {
		t.FailNow()
	}
	n := nodes[1]
	n.client.CloseIdleConnections()
	id := mineBlocks(t, n, 1, 1)[0]
	pair[1] = observeFork(t, n)
	if chainDigestEqual(pair[0].First, pair[1].First) || pair[1].Height != height+1 || pair[1].Outputs != height+7 || !chainDigestEqual(pair[1].Tip, id) || chainDigestEqual(pair[0].UTXO, pair[1].UTXO) {
		t.Fatal("expected independent dense branches")
	}
	return pair
}

func TestDIP360DogeGoBurstReorg(t *testing.T) {
	if os.Getenv("DIP360_CHAIN_NODE") == "" {
		t.Skip("requires isolated Regtest node")
	}
	if os.Getenv("DIP360_BURST_REORG_MILLION") == "1" {
		runBurstReorg(t, burstPair(t, 1000000, 8, 1024))
		return
	}
	runBurstReorg(t, burstPair(t, 16384, 4, 16))
}

func runBurstReorg(t *testing.T, pair [2]forkObservation) {
	t.Helper()
	c := startStreamBudget(t, 720*time.Minute, "288MiB")
	runReplacement(t, c, pair, true)
}
