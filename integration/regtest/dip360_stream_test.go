//go:build darwin || linux

package regtest

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"syscall"
	"testing"
	"time"
)

type streamClient struct {
	cmd              *exec.Cmd
	in               io.WriteCloser
	enc              *json.Encoder
	dec              *json.Decoder
	dir, bin, budget string
	state            chainReply
	ctx              context.Context
}

func startStreamClient(t *testing.T, timeout time.Duration) *streamClient {
	return startStreamBudget(t, timeout, "")
}
func startStreamBudget(t *testing.T, timeout time.Duration, budget string) *streamClient {
	t.Helper()
	bin := os.Getenv("DIP360_CHAIN_NODE")
	if bin == "" {
		t.Skip("requires isolated DogeGo executable")
	}
	if !filepath.IsAbs(bin) {
		t.Fatal("absolute executable required")
	}
	dir := t.TempDir()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	c := &streamClient{dir: dir, bin: bin, ctx: ctx, budget: budget}
	t.Cleanup(func() {
		defer cancel()
		if c.cmd != nil {
			c.in.Close()
			if err := c.cmd.Wait(); err != nil {
				t.Error(err)
			}
		}
	})
	c.launch(t, false)
	return c
}
func (c *streamClient) launch(t *testing.T, restoreFloor bool) {
	t.Helper()
	cmd := exec.CommandContext(c.ctx, c.bin)
	cmd.Env = []string{"GOMAXPROCS=2", "DIP360_RECEIPT=" + c.state.Receipt}
	if c.budget != "" {
		cmd.Env = append(cmd.Env, "GOMEMLIMIT="+c.budget)
	}
	if restoreFloor {
		cmd.Env = append(cmd.Env, "DIP360_RESTORE_FLOOR=1")
	}
	cmd.Dir = c.dir
	cmd.Stderr = os.Stderr
	w, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	r, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err = cmd.Start(); err != nil {
		t.Fatal(err)
	}
	c.cmd, c.in, c.enc, c.dec = cmd, w, json.NewEncoder(w), json.NewDecoder(r)
}
func (c *streamClient) ask(t *testing.T, q chainCommand) chainReply {
	t.Helper()
	if err := c.enc.Encode(q); err != nil {
		t.Fatal(err)
	}
	var r chainReply
	if err := c.dec.Decode(&r); err != nil {
		t.Fatal(q.Op, err)
	}
	if r.Error != "" || r.Epoch == 0 || r.Epoch < c.state.Epoch || len(r.Receipt) != 64 ||
		(r.Epoch == c.state.Epoch && !chainDigestEqual(c.state.Receipt, r.Receipt)) {
		t.Fatalf("invalid state after %s: %s", q.Op, r.Error)
	}
	c.state = r
	return r
}
func (c *streamClient) restart(t *testing.T) {
	t.Helper()
	c.restartMode(t, false)
}
func (c *streamClient) restartMode(t *testing.T, loseFloor bool) {
	t.Helper()
	var anchor string
	if loseFloor {
		// Save the acknowledged receipt outside the follower before killing it.
		anchor = filepath.Join(t.TempDir(), "receipt")
		f, err := os.OpenFile(anchor, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
		if err != nil {
			t.Fatal(err)
		}
		if _, err = f.WriteString(c.state.Receipt); err == nil {
			err = f.Sync()
		}
		closeErr := f.Close()
		if err != nil || closeErr != nil {
			t.Fatal("save controller receipt")
		}
	}
	old := c.state
	if err := c.cmd.Process.Kill(); err != nil {
		t.Fatal(err)
	}
	// Keep stdin open until Wait reaps the process. Closing it here
	// races signal delivery with a normal EOF shutdown.
	killed := c.cmd
	c.cmd = nil
	err := killed.Wait()
	exit, ok := err.(*exec.ExitError)
	if !ok || c.ctx.Err() != nil {
		t.Fatalf("expected forced exit: %v", err)
	}
	status, ok := exit.Sys().(syscall.WaitStatus)
	if !ok || !status.Signaled() || status.Signal() != syscall.SIGKILL {
		t.Fatalf("unexpected termination: %v", err)
	}
	if usage, ok := killed.ProcessState.SysUsage().(*syscall.Rusage); ok {
		peak := usage.Maxrss
		if runtime.GOOS == "linux" {
			peak *= 1024
		}
		t.Logf("peer peak RSS at %d: %d bytes", old.Height, peak)
	}
	if loseFloor {
		if err := os.Rename(filepath.Join(c.dir, "dip360.floor"), anchor+".lost"); err != nil {
			t.Fatal(err)
		}
		c.state.Receipt = ""
		data, err := os.ReadFile(anchor)
		if err != nil || !chainDigestEqual(old.Receipt, string(data)) {
			t.Fatal("controller receipt mismatch")
		}
		c.state.Receipt = string(data)
	}
	c.launch(t, loseFloor)
	r := c.ask(t, chainCommand{Op: "status"})
	if !r.Fast || r.Replayed != 0 || r.Height != old.Height || r.Epoch != old.Epoch || !chainDigestEqual(r.Receipt, old.Receipt) || r.Downloaded != 0 || r.Disk && (r.Opened != 11 || r.Resident != 0) {
		t.Fatal("stream restart")
	}
	if loseFloor {
		data, err := os.ReadFile(filepath.Join(c.dir, "dip360.floor"))
		if err != nil || !chainDigestEqual(hex.EncodeToString(data), old.Receipt) {
			t.Fatal("floor not restored")
		}
		t.Logf("restored missing floor from independent receipt at %d", old.Height)
	}
}
func (c *streamClient) match(t *testing.T, want forkObservation) {
	t.Helper()
	r := c.state
	if r.Disk {
		r = c.ask(t, chainCommand{Op: "stats"})
	}
	if r.Height != want.Height || r.Outputs != want.Outputs || r.Work != want.Work || !chainDigestEqual(r.Tip, want.Tip) || !chainDigestEqual(r.UTXO, want.UTXO) {
		t.Fatalf("stream mismatch at height %d, expected %d", r.Height, want.Height)
	}
}

func TestDIP360DogeGoSoak(t *testing.T) {
	hours := 1
	if os.Getenv("DIP360_SOAK") == "3" {
		hours = 3
	} else if os.Getenv("DIP360_SOAK") == "2" {
		hours = 2
	} else if os.Getenv("DIP360_SOAK") != "1" {
		t.Skip("opt-in one, two or three hour loopback test")
	}
	duration := time.Duration(hours) * time.Hour
	c := startStreamClient(t, duration+30*time.Minute)
	offlineRestarts := 0
	bin := os.Getenv("DOGECOIND_PQ")
	var nodes [3]*node
	var ports []uint16
	for i := range nodes {
		n := startNode(t, bin, options{pq: true, dipVersion: 3, listen: true, bulkIndex: true})
		n.client.Timeout = 2 * time.Minute
		nodes[i] = n
		addr := netip.MustParseAddrPort(n.peer)
		if !addr.Addr().IsLoopback() {
			t.Fatal("loopback only")
		}
		ports = append(ports, addr.Port())
	}
	const initial = 4096 // exercise disk-backed lookups during outages
	var ids []string
	var coins []nativeCoin
	value := uint64(512 * testCoin)
	if hours >= 2 {
		seed := startNode(t, bin, options{wallet: true, pq: true, dipVersion: 3})
		seed.client.Timeout = 2 * time.Minute
		ids, coins = fundNativeValue(t, seed, 3, []byte{1, 2}, value)
		nodes[0].client.CloseIdleConnections()
		transfer(t, seed, nodes[0], ids)
	} else {
		ids = mineBlocks(t, nodes[0], 19, 0)
	}
	for len(ids) < initial {
		ids = append(ids, mineBlocks(t, nodes[0], min(256, initial-len(ids)), 1)...)
	}
	for _, n := range nodes[1:] {
		n.client.CloseIdleConnections()
		transfer(t, nodes[0], n, ids)
	}
	if !c.ask(t, chainCommand{Op: "sync", Port: ports[0]}).Disk {
		t.Fatal("expected disk-backed state")
	}
	nodes[0].client.CloseIdleConnections()
	c.match(t, observeFork(t, nodes[0]))
	follow := func() { c.ask(t, chainCommand{Op: "follow", Ports: ports}) }
	follow()
	start := time.Now()
	rounds, losses, restarts := 0, 0, 0
	for time.Since(start) < duration {
		leader := rounds % 3
		outage := rounds%10 == 0
		// A sleep can outlast Core's HTTP keep-alive. Drop idle test
		// connections instead of retrying any state-changing RPC.
		for _, n := range nodes {
			n.client.CloseIdleConnections()
		}
		before := c.ask(t, chainCommand{Op: "status"})
		for i, n := range nodes {
			if outage || i != leader {
				n.must(t, "setnetworkactive", nil, false)
			}
		}
		if outage {
			awaitNode(t, "all peers unavailable", func() bool {
				r := c.ask(t, chainCommand{Op: "status"})
				if !chainDigestEqual(r.Receipt, before.Receipt) {
					t.Fatal("outage advanced state")
				}
				return r.Outages > before.Outages
			})
			losses++
			if hours >= 2 && rounds%40 == 0 {
				// Kill the follower while all three peers are still down.
				// The replacement must independently observe the outage.
				c.restartMode(t, hours == 3)
				offlineRestarts++
				follow()
				before = c.state
				awaitNode(t, "offline restart", func() bool {
					r := c.ask(t, chainCommand{Op: "status"})
					if r.Height != before.Height || !chainDigestEqual(r.Receipt, before.Receipt) {
						t.Fatal("offline restart changed chain")
					}
					return r.Outages > before.Outages
				})
			}
			nodes[leader].must(t, "setnetworkactive", nil, true)
		}
		var want []string
		if hours >= 2 {
			want = sendMixed(t, nodes[leader], coins, value)
			value -= testCoin
		}
		mined := mineBlocks(t, nodes[leader], 1, 1)
		checkMixed(t, nodes[leader], mined[0], want)
		awaitNode(t, "rotating leader", func() bool { return c.ask(t, chainCommand{Op: "status"}).Height == before.Height+1 })
		if c.state.Epoch != before.Epoch+1 || outage && c.state.Recoveries <= before.Recoveries {
			t.Fatal("failover accounting")
		}
		c.match(t, observeFork(t, nodes[leader]))
		for i, n := range nodes {
			if i != leader {
				transfer(t, nodes[leader], n, mined)
				n.must(t, "setnetworkactive", nil, true)
			}
		}
		rounds++
		if rounds%20 == 0 {
			c.ask(t, chainCommand{Op: "unfollow"})
			c.restart(t)
			restarts++
			follow()
			t.Logf("elapsed %s, rounds %d, full outages %d, restarts %d", time.Since(start).Round(time.Second), rounds, losses, restarts)
		}
		time.Sleep(min(30*time.Second, duration-time.Since(start)))
	}
	c.ask(t, chainCommand{Op: "unfollow"})
	for _, n := range nodes {
		n.client.CloseIdleConnections()
		c.match(t, observeFork(t, n))
	}
	if rounds < 60*hours || losses < 6*hours || restarts < 3*hours || c.state.Height != initial+rounds {
		t.Fatal("insufficient soak progress")
	}
	if hours >= 2 {
		if offlineRestarts < (60*hours+39)/40 {
			t.Fatal("insufficient offline restarts")
		}
		t.Logf("%d confirmed mixed native payments during failover, %d additional offline restarts", rounds*2, offlineRestarts)
	}
	t.Logf("three peers agree at %d after %s, rounds %d, full outages %d, restarts %d", c.state.Height, time.Since(start).Round(time.Second), rounds, losses, restarts)
}

func TestDIP360DogeGoStream(t *testing.T) {
	if os.Getenv("DIP360_CHAIN_NODE") == "" {
		t.Skip("requires Regtest node")
	}
	depth := 16384
	if os.Getenv("DIP360_DEEP_MILLION") == "1" {
		depth = 1000000
	}
	runStreamFork(t, makeForkPair(t, depth))
}
func runStreamFork(t *testing.T, pair [2]forkObservation) {
	timeout := 25 * time.Minute
	if pair[0].Height >= 1000000 {
		timeout = 150 * time.Minute
	}
	runReplacement(t, startStreamClient(t, timeout), pair, false)
}

func runReplacement(t *testing.T, c *streamClient, pair [2]forkObservation, dense bool) {
	t.Helper()
	if pair[0].Height+1 != pair[1].Height || chainDigestEqual(pair[0].First, pair[1].First) {
		t.Fatal("fork depth")
	}
	for i, want := range pair {
		reused := 0
		if dense && i == 1 {
			// Interrupt an uncommitted replacement. Even when the local
			// floor is lost, the controller must recover the old branch.
			reused = 4096
			c.checkpoint(t, want.Port, reused, 0, 0)
			c.restartMode(t, true)
			c.match(t, pair[0])
		}
		before := c.ask(t, chainCommand{Op: "status"})
		started := time.Now()
		r := c.ask(t, chainCommand{Op: "sync", Port: want.Port})
		if r.Height != want.Height || r.Detached != i*pair[0].Height || r.Reused != reused || r.Downloaded != want.Height-reused || r.Epoch != before.Epoch+1 || r.Written != want.Height || r.Pages != (want.Height+1999)/2000 || r.Window != 256 || !r.Disk || r.Resident != 0 {
			t.Fatalf("height=%d detached=%d downloads=%d writes=%d pages=%d window=%d", r.Height, r.Detached, r.Downloaded, r.Written, r.Pages, r.Window)
		}
		if dense && (r.Outputs != want.Height+6 || len(r.Pool) != 0 || r.Orphans != 0 || r.PeakDirty > 4109 || r.Drains < want.Height/4096) {
			t.Fatal("dense replacement retained stale state")
		}
		c.match(t, want)
		t.Logf("Core match at %d: detached=%d, downloaded=%d, pages=%d, window=%d, elapsed=%s", r.Height, r.Detached, r.Downloaded, r.Pages, r.Window, time.Since(started))
		c.restart(t)
		c.match(t, want)
		t.Logf("receipt restart at %d: 11 historical reads, zero replay", r.Height)
	}
	last := c.state
	shorter := c.ask(t, chainCommand{Op: "sync", Port: pair[0].Port})
	if shorter.Downloaded != 0 || shorter.Written != 0 || shorter.Epoch != last.Epoch || !chainDigestEqual(shorter.Receipt, last.Receipt) {
		t.Fatal("shorter fork changed chain")
	}
	c.match(t, pair[1])
	t.Log("shorter peer cannot roll the winning chain back")
}

func TestDIP360DogeGoMixed(t *testing.T) {
	if os.Getenv("DIP360_CHAIN_NODE") == "" {
		t.Skip("requires isolated DogeGo executable")
	}
	height := 16384
	if os.Getenv("DIP360_MIXED_MILLION") == "1" {
		height = 1000000
	}
	runMixed(t, mixedFork(t, height))
}

func (c *streamClient) checkpoint(t *testing.T, port uint16, limit, continued, cached int) int {
	t.Helper()
	before := c.state
	r := c.ask(t, chainCommand{Op: "checkpoint", Port: port, Limit: limit})
	if !r.Paused || r.Continued != continued || r.Reused != cached || r.Downloaded != limit || r.Requests != limit/64 || r.Drains == 0 || r.Written != 0 || r.Detached != 0 || r.Height != before.Height || r.Epoch != before.Epoch || !chainDigestEqual(r.Receipt, before.Receipt) || !chainDigestEqual(r.Tip, before.Tip) {
		t.Fatalf("checkpoint: height=%d continued=%d cached=%d downloaded=%d requests=%d drains=%d", r.Height, r.Continued, r.Reused, r.Downloaded, r.Requests, r.Drains)
	}
	t.Logf("checkpoint: continued %d in memory, revalidated %d cached, downloaded %d, active receipt unchanged", continued, cached, limit)
	return r.Requests
}

func runMixed(t *testing.T, fork forkObservation) {
	c := startStreamClient(t, 180*time.Minute)
	initial := c.ask(t, chainCommand{Op: "status"})
	limit := min(65536, fork.Height/2)
	start := time.Now()
	requests := c.checkpoint(t, fork.Port, limit/2, 0, 0)
	requests += c.checkpoint(t, fork.Port, limit/2, limit/2, 0)
	c.restart(t)
	r := c.ask(t, chainCommand{Op: "sync", Port: fork.Port})
	if r.Paused || r.Continued != 0 || r.Height != fork.Height || r.Reused != limit || r.Downloaded != fork.Height-limit || r.Written != fork.Height || r.Detached != 0 || !r.Disk || r.Resident != 0 || r.Window != 256 || r.Epoch != initial.Epoch+1 || r.PeakDirty < 4096 || r.PeakDirty > 4100 || r.Drains < fork.Height/4096 || r.Requests != (r.Downloaded+63)/64 {
		t.Fatalf("resumed height=%d downloaded=%d reused=%d requests=%d dirty=%d drains=%d", r.Height, r.Downloaded, r.Reused, r.Requests, r.PeakDirty, r.Drains)
	}
	c.match(t, fork)
	t.Logf("mixed Core match at %d: revalidated %d cached, downloaded %d after restart, %d total body requests, peak dirty %d, %d coin flushes, elapsed %s", r.Height, r.Reused, r.Downloaded, requests+r.Requests, r.PeakDirty, r.Drains, time.Since(start))
	c.restart(t)
	c.match(t, fork)
	tip := c.ask(t, chainCommand{Op: "sync", Port: fork.Port})
	if tip.Downloaded != 0 || tip.Reused != 0 || tip.Requests != 0 || !chainDigestEqual(tip.Receipt, r.Receipt) {
		t.Fatal("mixed restart downloaded history")
	}
	t.Logf("mixed receipt restart at %d, 11 historical reads, zero replay or redownload", tip.Height)
}
