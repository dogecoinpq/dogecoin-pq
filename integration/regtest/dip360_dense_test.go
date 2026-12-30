//go:build darwin || linux

package regtest

import (
	"os"
	"testing"
	"time"
)

// Six independent payment chains fill the fixture's transaction budget.
// Start just past a spill boundary, with all six parents on disk.
func denseFork(t *testing.T, count int) forkObservation {
	t.Helper()
	const height, start = 16384, 4096
	bin := os.Getenv("DOGECOIND_PQ")
	if bin == "" {
		t.Skip("requires isolated Core overlay")
	}
	if count < 1 || count > height-start {
		t.Fatal("dense length")
	}
	opts := options{wallet: true, pq: true, dipVersion: 3, dipLimits: true}
	seed := startNode(t, bin, opts)
	value := uint64(count+10) * testCoin
	history, coins := fundNativeValue(t, seed, 3, []byte{1, 2, 1, 2, 1, 2}, value)
	opts.wallet, opts.bulkIndex, opts.listen = false, true, true
	n := startNode(t, bin, opts)
	n.client.Timeout = 3 * time.Minute
	transfer(t, seed, n, history)
	advance := func(target *node, to int) {
		from := len(history)
		for from < to {
			step := min(256, to-from)
			history = append(history, mineBlocks(t, target, step, 1)...)
			from += step
		}
	}
	advance(n, start)
	for i := 0; i < count; i++ {
		want := sendMixed(t, n, coins, value)
		value -= testCoin
		id := mineBlocks(t, n, 1, 1)[0]
		checkMixed(t, n, id, want)
		history = append(history, id)
		if (i+1)%256 == 0 {
			t.Logf("dense blocks %d, confirmed payments %d", i+1, 6*(i+1))
		}
	}
	// The extra Core limits have their own service bit. Do not claim
	// support for that profile on a standard v3 verification peer.
	strict := observeFork(t, n)
	opts.dipLimits = false
	relay := startNode(t, bin, opts)
	relay.client.Timeout = 3 * time.Minute
	transfer(t, n, relay, history)
	copied := observeFork(t, relay)
	if strict.Height != start+count || copied.Height != strict.Height || copied.Outputs != strict.Outputs || copied.Work != strict.Work ||
		!chainDigestEqual(copied.Tip, strict.Tip) || !chainDigestEqual(copied.UTXO, strict.UTXO) {
		t.Fatal("dense profile transfer mismatch")
	}
	t.Logf("limited and standard Core agree at %d after independent block submission", copied.Height)
	advance(relay, height)
	var valid bool
	relay.must(t, "verifychain", &valid, 4, 288)
	fork := observeFork(t, relay)
	if !valid || fork.Height != height || fork.Outputs != height+len(coins) {
		t.Fatal("dense source mismatch")
	}
	t.Logf("Core checked %d blocks, %d consecutive six-payment blocks, %d ML-DSA-44 and %d ML-DSA-87 spends, %d outputs", height, count, 3*count, 3*count, fork.Outputs)
	return fork
}

func TestDIP360DogeGoDense(t *testing.T) {
	if os.Getenv("DIP360_DENSE") != "1" || os.Getenv("DIP360_CHAIN_NODE") == "" {
		t.Skip("opt-in dense Regtest")
	}
	runDense(t, denseFork(t, 2048))
}

func runDense(t *testing.T, fork forkObservation) {
	c := startStreamClient(t, 60*time.Minute)
	initial := c.ask(t, chainCommand{Op: "status"})
	requests := c.checkpoint(t, fork.Port, 4096, 0, 0)
	requests += c.checkpoint(t, fork.Port, 1024, 4096, 0)
	c.restart(t)
	requests += c.checkpoint(t, fork.Port, 1024, 0, 5120)
	requests += c.checkpoint(t, fork.Port, 2048, 6144, 0)
	c.restart(t)
	requests += c.checkpoint(t, fork.Port, 1024, 0, 8192)
	r := c.ask(t, chainCommand{Op: "sync", Port: fork.Port})
	if r.Paused || r.Height != fork.Height || r.Continued != 9216 || r.Reused != 0 || r.Downloaded != fork.Height-9216 || requests+r.Requests != fork.Height/64 || r.Epoch != initial.Epoch+1 || !r.Disk || r.Resident != 0 || r.Written != fork.Height || r.Detached != 0 || r.PeakDirty < 4096 || r.PeakDirty > 4109 || r.Drains < 4 {
		t.Fatalf("dense resume: height %d, continued %d, downloaded %d, peak dirty %d", r.Height, r.Continued, r.Downloaded, r.PeakDirty)
	}
	c.match(t, fork)
	c.restart(t)
	c.match(t, fork)
	t.Logf("dense Core match at %d, five checkpoints, %d total body requests, peak dirty %d, %d flushes, final receipt restart without replay", r.Height, requests+r.Requests, r.PeakDirty, r.Drains)
}
