package regtest

import (
	"bytes"
	"context"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"io"
	"math/big"
	"net/netip"
	"os"
	"os/exec"
	"slices"
	"testing"
	"time"
)

type chainCommand struct {
	Limit int
	Op    string
	Port  uint16
	Ports []uint16
	Raw   []byte
	ID    string
}
type chainReply struct {
	Continued                                                                int
	Paused                                                                   bool
	Reused, Requests, PeakDirty, Drains                                      int
	Window                                                                   int
	Outages, Recoveries                                                      int
	AuditReceipt                                                             string
	Disk                                                                     bool
	Resident, Buckets, Audited                                               int
	Auditing                                                                 bool
	Opened, Reads, CoinWrites, Switches                                      int
	Fast                                                                     bool
	Replayed, Pages, Parallel                                                int
	Epoch                                                                    uint64
	Receipt                                                                  string
	Written, Orphans, Polls, Failures, AutoBlocks, AutoDetached, AutoWritten int
	Height, Outputs, Detached, LastTxs, Downloaded                           int
	Tip, Work, UTXO, Candidate                                               string
	Pool                                                                     []string
	Received                                                                 []byte
	Error                                                                    string
}

func chainDigestEqual(a, b string) bool {
	if len(a) != 64 || len(b) != 64 {
		return false
	}
	var x, y [32]byte
	_, e1 := hex.Decode(x[:], []byte(a))
	_, e2 := hex.Decode(y[:], []byte(b))
	return e1 == nil && e2 == nil && subtle.ConstantTimeCompare(x[:], y[:]) == 1
}

// Core RPC is a postcondition oracle. Only a port, locally submitted spends
// and mempool commands cross the controller pipe to the DogeGo node.
func TestDIP360DogeGoChain(t *testing.T)    { runDogeGoChain(t, 2) }
func TestDIP360DogeGoRecovery(t *testing.T) { runDogeGoChain(t, 128) }

func TestDIP360DogeGoThousand(t *testing.T) { runDogeGoChain(t, 1024) }

func TestDIP360DogeGoHundredThousand(t *testing.T) { runDogeGoChain(t, 100000) }

func TestDIP360DogeGoMillion(t *testing.T) {
	if os.Getenv("DIP360_MILLION") != "1" {
		t.Skip("opt-in million-block Regtest")
	}
	runDogeGoChain(t, 1000000)
}

func chainTxID(tx nativeTx) string {
	h := hash256(tx.stripped)
	slices.Reverse(h[:])
	return hex.EncodeToString(h[:])
}

func chainChild(t *testing.T, coin nativeCoin, parent nativeTx, value uint64) nativeTx {
	coin.point = [36]byte{}
	h := hash256(parent.stripped)
	copy(coin.point[:], h[:])
	return nativeSpendValue(t, []nativeCoin{coin}, value, 1)
}

func chainPool(ids, want []string) bool {
	a, b := slices.Clone(ids), slices.Clone(want)
	slices.Sort(a)
	slices.Sort(b)
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if !chainDigestEqual(a[i], b[i]) {
			return false
		}
	}
	return true
}

func runDogeGoChain(t *testing.T, depth int) {
	deep := depth > 100
	scale := depth >= 1000
	mine := func(n *node, count int) []string {
		t.Helper()
		var ids []string
		for count > 0 {
			batch := min(count, 32)
			ids = append(ids, mineBlocks(t, n, batch, 1)...)
			count -= batch
		}
		return ids
	}
	path := os.Getenv("DIP360_CHAIN_NODE")
	if path == "" {
		t.Skip("requires DogeGo Regtest node")
	}
	bin := os.Getenv("DOGECOIND_PQ")
	if bin == "" {
		t.Fatal("missing Regtest daemon")
	}
	bulkTest := depth >= 100000
	opts := options{pq: true, dipVersion: 3, listen: true, wallet: !bulkTest, bulkIndex: bulkTest}
	a := startNode(t, bin, opts)
	var b *node
	if !bulkTest {
		b = startNode(t, bin, opts)
	}
	if bulkTest {
		// A mining batch may outlive the short default RPC timeout.
		// Never retry a timed-out generation request.
		a.client.Timeout = 2 * time.Minute
		// Leave room for the monotonically increasing median timestamp.
		start := time.Now().Unix() - int64(depth/5) - 1600
		a.must(t, "setmocktime", nil, start)
		mineBlocks(t, a, 19, 0)
		for height := 19; height < depth; {
			// A frozen clock eventually puts the MTP successor more than
			// two hours ahead of Core's adjusted time. Advance only this
			// disposable node's clock, keeping the entire fixture in the past.
			a.must(t, "setmocktime", nil, start+int64(height/5))
			count := min(256, depth-height)
			mineBlocks(t, a, count, 1)
			height += count
			if height/(depth/4) != (height-count)/(depth/4) {
				t.Logf("Core fixture height %d", height)
			}
		}
		a.must(t, "setmocktime", nil, 0)
		var generated int
		a.must(t, "getblockcount", &generated)
		if generated != depth {
			t.Fatalf("unexpected generated height %d", generated)
		}
		var verified bool
		a.must(t, "verifychain", &verified, 4, 288)
		if !verified {
			t.Fatal("Core verification failed")
		}
		t.Logf("Core generated %d Regtest blocks, verified the last 288 at level 4", depth)
	}
	limit := 6 * time.Minute
	if depth == 1000000 {
		limit = 100 * time.Minute
	} else if bulkTest {
		limit = 22 * time.Minute
	} else if scale {
		// Keep Core's full Regtest index consistency checks enabled during
		// bulk generation. Debug builds visit the growing index repeatedly.
		limit = 16 * time.Minute
	}
	ctx, cancel := context.WithTimeout(context.Background(), limit)
	defer cancel()
	dir := t.TempDir()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	var receipt string
	var epoch uint64
	var cmd *exec.Cmd
	var stdin io.WriteCloser
	var send *json.Encoder
	var recv *json.Decoder
	launch := func() {
		t.Helper()
		child := exec.CommandContext(ctx, path)
		child.Dir = dir
		child.Env = []string{"GOMAXPROCS=2", "DIP360_RECEIPT=" + receipt}
		in, err := child.StdinPipe()
		if err != nil {
			t.Fatal(err)
		}
		out, err := child.StdoutPipe()
		if err != nil {
			t.Fatal(err)
		}
		child.Stderr = os.Stderr
		if err = child.Start(); err != nil {
			t.Fatal(err)
		}
		cmd, stdin = child, in
		send, recv = json.NewEncoder(in), json.NewDecoder(out)
	}
	launch()
	defer func() {
		if cmd != nil {
			stdin.Close()
			if err := cmd.Wait(); err != nil {
				t.Error("DogeGo node", err)
			}
		}
	}()
	ask := func(q chainCommand, want string) chainReply {
		t.Helper()
		if err := send.Encode(q); err != nil {
			t.Fatal(err)
		}
		var r chainReply
		if err := recv.Decode(&r); err != nil {
			t.Fatal(q.Op, err)
		}
		if r.Error != want {
			t.Fatalf("%s: got %q want %q", q.Op, r.Error, want)
		}
		if len(r.Receipt) != 64 || r.Epoch == 0 || r.Epoch < epoch || r.Epoch == epoch && !chainDigestEqual(r.Receipt, receipt) {
			t.Fatal("receipt regression")
		}
		receipt, epoch = r.Receipt, r.Epoch
		return r
	}
	syncFrom := func(n *node) chainReply {
		t.Helper()
		addr := netip.MustParseAddrPort(n.peer)
		if !addr.Addr().IsLoopback() {
			t.Fatal("loopback only")
		}
		return ask(chainCommand{Op: "sync", Port: addr.Port()}, "")
	}
	// The controller registers candidates once. It never tells the node
	// which peer has the winning tip, or when to poll it.
	follow := func(height int, afterStart func()) chainReply {
		t.Helper()
		ports := []uint16{netip.MustParseAddrPort(a.peer).Port(), netip.MustParseAddrPort(b.peer).Port()}
		ask(chainCommand{Op: "follow", Ports: []uint16{ports[0], ports[0]}}, "peer ports")
		ask(chainCommand{Op: "follow", Ports: ports}, "")
		afterStart()
		awaitNode(t, "automatic two-peer sync", func() bool {
			r := ask(chainCommand{Op: "status"}, "")
			return r.Polls >= 3 && r.Height == height
		})
		r := ask(chainCommand{Op: "unfollow"}, "")
		if r.Failures != 0 || r.Polls < 3 || r.Height != height {
			t.Fatalf("automatic sync height=%d polls=%d failures=%d", r.Height, r.Polls, r.Failures)
		}
		t.Logf("automatic sync: two peers, height %d, %d bodies downloaded, %d detached, %d block rows written", height, r.AutoBlocks, r.AutoDetached, r.AutoWritten)
		return r
	}
	match := func(n *node, r chainReply) {
		t.Helper()
		if r.Disk {
			stats := ask(chainCommand{Op: "stats"}, "")
			if !chainDigestEqual(stats.Receipt, r.Receipt) || stats.Height != r.Height || stats.Outputs != r.Outputs {
				t.Fatal("state changed during comparison")
			}
			r.UTXO = stats.UTXO
		}
		var stat struct {
			Height, Txouts int
			BestBlock      string
			Hash           string `json:"hash_serialized"`
		}
		n.must(t, "gettxoutsetinfo", &stat)
		var chain struct{ Chainwork string }
		n.must(t, "getblockchaininfo", &chain)
		work, ok := new(big.Int).SetString(chain.Chainwork, 16)
		if !ok || r.Work != work.Text(16) || r.Height != stat.Height || r.Outputs != stat.Txouts || !chainDigestEqual(r.Tip, stat.BestBlock) || !chainDigestEqual(r.UTXO, stat.Hash) {
			t.Fatalf("DogeGo/Core mismatch: heights %d/%d outputs %d/%d tip=%v UTXO=%v work %s/%s", r.Height, stat.Height, r.Outputs, stat.Txouts, chainDigestEqual(r.Tip, stat.BestBlock), chainDigestEqual(r.UTXO, stat.Hash), r.Work, chain.Chainwork)
		}
	}
	restart := func(n *node, before chainReply) {
		t.Helper()
		if err := cmd.Process.Kill(); err != nil {
			t.Fatal(err)
		}
		// Wait closes stdin after termination. An early EOF could cause
		// a clean shutdown before the signal arrives.
		killed := cmd
		cmd = nil
		if _, ok := killed.Wait().(*exec.ExitError); !ok || ctx.Err() != nil {
			t.Fatal("expected forced exit")
		}
		launch()
		restored := ask(chainCommand{Op: "status"}, "")
		match(n, restored)
		if restored.Height >= 4096 && (!restored.Disk || restored.Resident != 0 || restored.Buckets != 0) {
			t.Fatal("unexpected resident coins or startup writes")
		}
		if restored.Height >= 256 && (restored.Opened != 11 || restored.Reads != 11) {
			t.Fatalf("unexpected historical reads at %d: %d", restored.Height, restored.Reads)
		}
		if restored.Height >= 256 {
			t.Logf("receipt startup height=%d history reads=%d live outputs=%d resident=%d", restored.Height, restored.Opened, restored.Outputs, restored.Resident)
		}
		if !restored.Fast || restored.Replayed != 0 || restored.Epoch != before.Epoch || !chainDigestEqual(restored.Receipt, before.Receipt) {
			t.Fatal("receipt-bound fast start")
		}
		if !chainPool(restored.Pool, before.Pool) || restored.Downloaded != 0 {
			t.Fatal("offline pool recovery")
		}
		synced := syncFrom(n)
		match(n, synced)
		if synced.Downloaded != 0 || !chainPool(synced.Pool, before.Pool) {
			t.Fatal("redundant download")
		}
		t.Logf("zero blocks replayed, offline recovery at %d, %d pool entries, no block redownload", restored.Height, len(restored.Pool))
	}
	submit := func(n *node, tx nativeTx) string {
		t.Helper()
		var id string
		n.must(t, "sendrawtransaction", &id, hex.EncodeToString(tx.wire))
		return id
	}
	if bulkTest {
		started := time.Now()
		initial := syncFrom(a)
		if initial.Height != depth || initial.Pages != depth/2000 || !initial.Disk || initial.Resident != 0 || initial.Downloaded != depth || initial.Written != depth || initial.CoinWrites != initial.Outputs {
			t.Fatalf("initial sync: height=%d pages=%d downloaded=%d written=%d coins=%d", initial.Height, initial.Pages, initial.Downloaded, initial.Written, initial.CoinWrites)
		}
		match(a, initial)
		t.Logf("%d blocks from Core, %d nonempty pages, %d live outputs, sync and comparison %s", depth, initial.Pages, initial.Outputs, time.Since(started))
		restart(a, initial)
		mineBlocks(t, a, 1, 1)
		plus := syncFrom(a)
		if plus.Height != depth+1 || plus.Written != 1 || plus.Downloaded != 1 || plus.Reads != 11 || plus.CoinWrites != 1 || plus.Buckets != 1 || plus.Resident != 0 {
			t.Fatalf("append: height=%d writes=%d reads=%d coins=%d", plus.Height, plus.Written, plus.Reads, plus.CoinWrites)
		}
		match(a, plus)
		t.Logf("%d: one new body, one native coin write, one updated bucket, zero additional history reads", depth+1)
		restart(a, plus)
		started = time.Now()
		report := ask(chainCommand{Op: "audit"}, "")
		for report.Auditing && time.Since(started) < 15*time.Minute {
			time.Sleep(250 * time.Millisecond)
			report = ask(chainCommand{Op: "status"}, "")
		}
		if report.Auditing || report.Audited != depth+1 || !chainDigestEqual(report.AuditReceipt, plus.Receipt) || !chainDigestEqual(report.Receipt, plus.Receipt) {
			t.Fatalf("snapshot audit at %d", report.Audited)
		}
		t.Logf("background snapshot audit through %d in %s", report.Audited, time.Since(started))
		return
	}
	history, coins := fundNativeSchemes(t, a, 3, []byte{1, 2, 1})
	transfer(t, a, b, history)
	initial := syncFrom(a)
	match(a, initial)
	if initial.Written != 62 || initial.Downloaded != 62 || initial.Height != 62 || initial.Detached != 0 || len(initial.Pool) != 0 {
		t.Fatal("initial sync")
	}
	t.Log("DogeGo from genesis: 62 blocks, work, UTXO count and hash agree")
	first := nativeSpend(t, coins[:1], 1)
	second := nativeSpend(t, coins[1:2], 1)
	conflict := nativeSpend(t, []nativeCoin{coins[0], coins[2]}, 1, 1)
	tampered := bytes.Clone(first.wire)
	tampered[first.sigStart] ^= 1
	for _, bad := range []struct {
		raw    []byte
		reason string
	}{{tampered, "DIP360 signature"}, {first.stripped, "noncanonical or stripped"}} {
		if len(ask(chainCommand{Op: "admit", Raw: bad.raw}, bad.reason).Pool) != 0 {
			t.Fatal("polluted pool")
		}
	}
	survivors := []nativeTx{second}
	var invalidated []nativeTx
	if deep {
		child := chainChild(t, coins[1], second, 9*testCoin)
		survivors = append(survivors, child, chainChild(t, coins[1], child, 8*testCoin))
		invalidated = append(invalidated, chainChild(t, coins[0], first, 9*testCoin))
		ask(chainCommand{Op: "admit", Raw: child.wire}, "missing, immature or nonfinal input")
	}
	if scale {
		// Neither invalid signatures nor queued orphans may enter a durable pool.
		bad := bytes.Clone(invalidated[0].wire)
		bad[invalidated[0].sigStart] ^= 1
		// This sibling competes with the valid child but is also
		// waiting on an unrelated unknown parent.
		shared, unknown := coins[1], coins[0]
		shared.point = [36]byte{}
		h := hash256(second.stripped)
		copy(shared.point[:], h[:])
		unknown.point[0] ^= 1
		sibling := nativeSpendValue(t, []nativeCoin{shared, unknown}, 9*testCoin, 1, 1)
		prior := epoch
		for i, raw := range [][]byte{bad, survivors[2].wire, survivors[1].wire, sibling.wire, survivors[1].wire} {
			r := ask(chainCommand{Op: "offer", Raw: raw}, "")
			if r.Orphans != min(i+1, 4) || len(r.Pool) != 0 || r.Epoch != prior {
				t.Fatal("orphan quarantine")
			}
		}
	}
	firstID := submit(a, first)
	got := ask(chainCommand{Op: "receive"}, "")
	if scale && got.Orphans != 3 {
		t.Fatal("invalid orphan promoted or retained")
	}
	if !bytes.Equal(got.Received, first.wire) || len(got.Pool) != 1 || !chainDigestEqual(got.Pool[0], firstID) {
		t.Fatal("Core to DogeGo")
	}
	ask(chainCommand{Op: "admit", Raw: conflict.wire}, "mempool conflict")
	secondID := chainTxID(second)
	var survivorIDs []string
	for _, tx := range survivors {
		survivorIDs = append(survivorIDs, chainTxID(tx))
	}
	toRelay := append(slices.Clone(survivors), invalidated...)
	want := []string{firstID}
	for i, tx := range toRelay {
		if scale && (i == 1 || i == 2) {
			continue
		}
		if scale && i == 0 {
			want = append(want, survivorIDs...)
		} else {
			want = append(want, chainTxID(tx))
		}
		got = ask(chainCommand{Op: "admit", Raw: tx.wire}, "")
		if got.Orphans != 0 || got.Written != 0 || !chainPool(got.Pool, want) || inPool(t, a, chainTxID(tx)) {
			t.Fatal("local admission")
		}
	}
	if deep {
		if scale {
			t.Log("orphans: duplicate deduplicated, bad signature discarded, two descendants promoted in parent order, conflicting multi-input sibling evicted")
		}
		bad := bytes.Clone(survivors[1].wire)
		bad[survivors[1].sigStart] ^= 1
		ask(chainCommand{Op: "admit", Raw: bad}, "DIP360 signature")
		restart(a, got)
	}
	relay := func(n *node, txs []nativeTx) {
		t.Helper()
		for _, tx := range txs {
			id := chainTxID(tx)
			ask(chainCommand{Op: "announce", ID: id}, "")
			awaitNode(t, "DogeGo relay", func() bool { return inPool(t, n, id) })
			var raw string
			n.must(t, "getrawtransaction", &raw, id)
			if raw != hex.EncodeToString(tx.wire) {
				t.Fatal("witness mismatch")
			}
		}
	}
	relay(a, toRelay)
	mineBlocks(t, a, 1, 1)
	confirmed := syncFrom(a)
	match(a, confirmed)
	if confirmed.Written != 1 || confirmed.Downloaded != 1 || confirmed.LastTxs != 1+len(want) || len(confirmed.Pool) != 0 {
		t.Fatal("multi-transaction witness block")
	}
	t.Logf("Core to DogeGo and back: exact witness bytes, %d transactions, pool eviction", confirmed.LastTxs)
	var extended chainReply
	if scale {
		extended = follow(62+depth, func() { mine(a, depth-1) })
		if extended.AutoWritten != depth-1 || extended.AutoBlocks != depth-1 || extended.AutoDetached != 0 {
			t.Fatal("automatic extension")
		}
	} else {
		mine(a, depth-1)
		extended = syncFrom(a)
		if extended.Downloaded != depth-1 || extended.Written != depth-1 {
			t.Fatal("extension redownloaded shared history")
		}
	}
	match(a, extended)
	if deep {
		restart(a, extended)
	}
	otherID := submit(b, conflict)
	side := mine(b, depth)
	var tie chainReply
	var fetched int
	if scale {
		// The already synchronized peer is deliberately registered first.
		tie = follow(62+depth, func() {})
		if tie.AutoWritten != 0 || tie.AutoDetached != 0 {
			t.Fatal("changed tip on tie")
		}
		fetched = tie.AutoBlocks
	} else {
		tie = syncFrom(b)
		fetched = tie.Downloaded
	}
	match(a, tie)
	if tie.Written != 0 || fetched != depth || tie.Detached != 0 || !chainDigestEqual(tie.Candidate, side[depth-1]) || chainDigestEqual(tie.Tip, tie.Candidate) {
		t.Fatalf("equal-work fork: downloaded %d, detached %d", fetched, tie.Detached)
	}
	var tip string
	var winner chainReply
	if scale {
		winner = follow(63+depth, func() { tip = mine(b, 1)[0] })
		if winner.AutoWritten != depth+1 || winner.AutoBlocks != 1 || winner.AutoDetached != depth {
			t.Fatal("automatic fork switch")
		}
	} else {
		tip = mine(b, 1)[0]
		winner = syncFrom(b)
		if winner.Downloaded != 1 || winner.Written != depth+1 || winner.Detached != depth {
			t.Fatal("incremental fork switch")
		}
	}
	match(b, winner)
	if !chainPool(winner.Pool, survivorIDs) {
		t.Fatal("detached pool")
	}
	t.Logf("validated %d competing blocks at equal work, downloaded 1 new block to switch", fetched)
	if scale {
		syncFrom(b)
	}
	ask(chainCommand{Op: "admit", Raw: first.wire}, "missing, immature or nonfinal input")
	if deep {
		ask(chainCommand{Op: "admit", Raw: invalidated[0].wire}, "missing, immature or nonfinal input")
		restart(b, winner)
	}
	relay(b, survivors)
	a.must(t, "addnode", nil, b.peer, "onetry")
	awaitTip(t, a, tip)
	match(a, winner)
	awaitNode(t, "surviving detached payment", func() bool { return inPool(t, a, secondID) })
	if inPool(t, a, firstID) || inPool(t, a, otherID) {
		t.Fatal("stale or conflicting payment")
	}
	tip = mineBlocks(t, b, 1, 1)[0]
	awaitTip(t, a, tip)
	last := syncFrom(b)
	match(a, last)
	match(b, last)
	if last.Written != 1 || last.Downloaded != 1 || last.LastTxs != 1+len(survivors) || last.Height != 64+depth || len(last.Pool) != 0 || inPool(t, a, secondID) {
		t.Fatal("reconfirmation")
	}
	if deep {
		restart(b, last)
	}
	if scale {
		// Both peers advertise the same 10,000-block suffix before registration.
		// Repeated debug index checks make later batches slower. Bound
		// each generate call, and never retry a possibly completed batch.
		previousTimeout := b.client.Timeout
		b.client.Timeout = 2 * time.Minute
		more := mine(b, 10000)
		b.client.Timeout = previousTimeout
		t.Log("Core generated the 10,000-block suffix")
		awaitTip(t, a, more[len(more)-1])
		bulk := follow(last.Height+len(more), func() {})
		match(a, bulk)
		match(b, bulk)
		if bulk.AutoBlocks != len(more) || bulk.AutoWritten != len(more) || bulk.AutoDetached != 0 || bulk.Pages != 5 || bulk.Parallel != 2 {
			t.Fatalf("bulk pages=%d parallel=%d downloads=%d writes=%d", bulk.Pages, bulk.Parallel, bulk.AutoBlocks, bulk.AutoWritten)
		}
		t.Logf("10,000 blocks, %d full header pages, %d parallel body sources, height %d, UTXO matches both peers", bulk.Pages, bulk.Parallel, bulk.Height)
		restart(b, bulk)
		// Keep following while one of two synchronized peers goes
		// away. Replace the failed peer without resetting the active session.
		standby := startNode(t, bin, options{pq: true, dipVersion: 3, listen: true})
		port := func(n *node) uint16 { return netip.MustParseAddrPort(n.peer).Port() }
		ask(chainCommand{Op: "follow", Ports: []uint16{port(a), port(b)}}, "")
		awaitNode(t, "healthy set", func() bool { r := ask(chainCommand{Op: "status"}, ""); return r.Polls >= 2 && r.Failures == 0 })
		a.must(t, "stop", nil)
		select {
		case err := <-a.done:
			a.stopped = true
			if err != nil {
				t.Fatal(err)
			}
		case <-time.After(20 * time.Second):
			t.Fatal("isolated peer did not stop")
		}
		mine(b, 1)
		awaitNode(t, "peer loss", func() bool {
			r := ask(chainCommand{Op: "status"}, "")
			return r.Failures >= 1 && r.Height == bulk.Height+1
		})
		ask(chainCommand{Op: "peers", Ports: []uint16{port(b), port(b)}}, "peer ports")
		swapped := ask(chainCommand{Op: "peers", Ports: []uint16{port(b), port(standby)}}, "")
		if swapped.Switches != 1 || swapped.Failures < 1 || swapped.Epoch != bulk.Epoch+1 {
			t.Fatal("peer update reset follow state")
		}
		t.Log("automatic failover and live peer replacement retained the committed tip and poll counters")
		mine(b, 1)
		awaitNode(t, "fallback", func() bool {
			r := ask(chainCommand{Op: "status"}, "")
			return r.Height == bulk.Height+2 && r.Polls >= 3 && r.Failures >= 1
		})
		moved := ask(chainCommand{Op: "unfollow"}, "")
		match(b, moved)
		if moved.AutoBlocks != 2 || moved.AutoWritten != 2 || moved.AutoDetached != 0 || moved.CoinWrites != 1 || moved.Reads != 11 {
			t.Fatalf("fallback: downloaded=%d written=%d detached=%d coins=%d reads=%d", moved.AutoBlocks, moved.AutoWritten, moved.AutoDetached, moved.CoinWrites, moved.Reads)
		}
		t.Logf("automatic failover: one Core offline, %d failed polls, two incremental blocks through %d", moved.Failures, moved.Height)

		restart(b, moved)
		// The funding parent is fully spent on the active branch. The
		// disconnected parent of its child must be absent from the index.
		ask(chainCommand{Op: "offer", Raw: first.wire}, "missing, immature or nonfinal input")
		child := invalidated[0]
		if r := ask(chainCommand{Op: "offer", Raw: child.wire}, ""); r.Orphans != 1 {
			t.Fatal("detached parent index")
		}
		for i := 1; i <= 16; i++ {
			coin := coins[0]
			coin.point[0] ^= byte(i)
			orphan := nativeSpend(t, []nativeCoin{coin}, 1)
			reason := ""
			if i == 16 {
				reason = "orphan limit"
			}
			r := ask(chainCommand{Op: "offer", Raw: orphan.wire}, reason)
			if r.Orphans != min(i+1, 16) || r.Epoch != moved.Epoch || len(r.Pool) != 0 {
				t.Fatal("orphan capacity")
			}
		}
		ask(chainCommand{Op: "offer", Raw: child.wire}, "")
		bad := bytes.Clone(child.wire)
		bad[child.sigStart] ^= 1
		if r := ask(chainCommand{Op: "offer", Raw: bad}, "orphan witness conflict"); r.Orphans != 16 || r.Epoch != moved.Epoch {
			t.Fatal("full-queue duplicate")
		}
		t.Log("active spent and detached parents distinguished, full queue duplicate and witness conflict checked")
		// Spend a persisted output after restart, including a child in the
		// same block. Only the final output, coinbase and spent parent
		// should reach the batch. The transient output gets no tombstone.
		payment := chainChild(t, coins[1], survivors[2], 7*testCoin)
		change := chainChild(t, coins[1], payment, 6*testCoin)
		for _, tx := range []nativeTx{payment, change} {
			pending := ask(chainCommand{Op: "admit", Raw: tx.wire}, "")
			if pending.CoinWrites != 0 || pending.Buckets != 0 || !pending.Disk {
				t.Fatal("pool-only coin writes")
			}
			submit(b, tx)
		}
		pending := ask(chainCommand{Op: "status"}, "")
		restart(b, pending)
		mine(b, 1)
		paid := syncFrom(b)
		match(b, paid)
		if paid.CoinWrites != 3 || paid.Buckets < 1 || paid.Buckets > 3 || paid.Resident != 0 || paid.LastTxs != 3 || len(paid.Pool) != 0 {
			t.Fatalf("disk spend: writes=%d buckets=%d txs=%d", paid.CoinWrites, paid.Buckets, paid.LastTxs)
		}
		restart(b, paid)
		ask(chainCommand{Op: "admit", Raw: payment.wire}, "missing, immature or nonfinal input")
		t.Log("disk spend and same-block child: 3 coin mutations, no transient delete, pool and tip recovered")
		// Replace that block at the same height with a different timestamp.
		// Both transactions must be eligible again against restored undo.
		b.must(t, "invalidateblock", nil, paid.Tip)
		awaitNode(t, "detached disk spends", func() bool { return inPool(t, b, chainTxID(payment)) && inPool(t, b, chainTxID(change)) })
		b.must(t, "setmocktime", nil, time.Now().Unix()+60)
		mine(b, 2)
		b.must(t, "setmocktime", nil, 0)
		reorg := syncFrom(b)
		match(b, reorg)
		if reorg.Detached != 1 || reorg.Written != 2 || reorg.Height != paid.Height+1 || len(reorg.Pool) != 0 || reorg.Resident != 0 {
			t.Fatal("disk reorg")
		}
		restart(b, reorg)
		t.Log("disk-backed reorg: spent parent restored, both payments reconfirmed and restarted")
	}
	if depth == 2 {
		// Only the replacement has the next two blocks. Neither original
		// peer has a connection to it, so neither can serve the extension.
		replacement := startNode(t, bin, options{pq: true, dipVersion: 3, listen: true})
		var ids []string
		for h := 1; h <= last.Height; h++ {
			var id string
			b.must(t, "getblockhash", &id, h)
			ids = append(ids, id)
		}
		transfer(t, b, replacement, ids)
		mine(replacement, 2)
		port := func(n *node) uint16 { return netip.MustParseAddrPort(n.peer).Port() }
		ask(chainCommand{Op: "follow", Ports: []uint16{port(a), port(b)}}, "")
		awaitNode(t, "original peers polled", func() bool {
			r := ask(chainCommand{Op: "status"}, "")
			return r.Polls >= 2 && r.Height == last.Height && r.AutoBlocks == 0
		})
		ask(chainCommand{Op: "peers", Ports: []uint16{port(b), port(replacement)}}, "")
		awaitNode(t, "replacement supplied its extension", func() bool {
			return ask(chainCommand{Op: "status"}, "").Height == last.Height+2
		})
		updated := ask(chainCommand{Op: "unfollow"}, "")
		if updated.Switches != 1 || updated.AutoBlocks != 2 || updated.AutoWritten != 2 || updated.AutoDetached != 0 || updated.Failures != 0 {
			t.Fatal("live replacement accounting")
		}
		match(replacement, updated)
		match(a, last)
		match(b, last)
		t.Log("live replacement supplied both new blocks at 68, original peers remained at 66")
		// Disable only the disposable Core peers. No ports or controller
		// receipt change during the outage or the automatic rejoin.
		for _, n := range []*node{b, replacement} {
			n.must(t, "setnetworkactive", nil, false)
		}
		ask(chainCommand{Op: "follow", Ports: []uint16{port(b), port(replacement)}}, "")
		awaitNode(t, "both peers offline", func() bool {
			r := ask(chainCommand{Op: "status"}, "")
			if !chainDigestEqual(r.Receipt, updated.Receipt) || r.Height != updated.Height || r.AutoWritten != 0 {
				t.Fatal("outage changed committed state")
			}
			return r.Outages > 0 && r.Failures >= 2
		})
		mine(replacement, 2)
		replacement.must(t, "setnetworkactive", nil, true)
		awaitNode(t, "same port returned", func() bool {
			r := ask(chainCommand{Op: "status"}, "")
			return r.Recoveries >= 1 && r.Height == updated.Height+2
		})
		rejoined := ask(chainCommand{Op: "unfollow"}, "")
		if rejoined.AutoBlocks != 2 || rejoined.AutoWritten != 2 || rejoined.Switches != 0 || rejoined.Epoch != updated.Epoch+1 {
			t.Fatal("rejoin accounting")
		}
		match(replacement, rejoined)
		restart(replacement, rejoined)
		t.Log("both peers offline, same-port rejoin and receipt recovery at 70")
	}
	t.Logf("DogeGo/Core reorg: depth %d replaced, %d surviving payments confirmed at %d, all UTXO hashes agree", depth, len(survivors), last.Height)
}
