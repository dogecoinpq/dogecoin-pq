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
	Op   string
	Port uint16
	Raw  []byte
	ID   string
}
type chainReply struct {
	Height, Outputs, Detached, LastTxs, Downloaded int
	Tip, Work, UTXO, Candidate                     string
	Pool                                           []string
	Received                                       []byte
	Error                                          string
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
	path := os.Getenv("DIP360_CHAIN_NODE")
	if path == "" {
		t.Skip("requires DogeGo Regtest node")
	}
	bin := os.Getenv("DOGECOIND_PQ")
	if bin == "" {
		t.Fatal("missing Regtest daemon")
	}
	opts := options{pq: true, dipVersion: 3, listen: true, wallet: true}
	a, b := startNode(t, bin, opts), startNode(t, bin, opts)
	history, coins := fundNativeSchemes(t, a, 3, []byte{1, 2, 1})
	transfer(t, a, b, history)
	ctx, cancel := context.WithTimeout(context.Background(), 150*time.Second)
	defer cancel()
	dir := t.TempDir()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	var cmd *exec.Cmd
	var stdin io.WriteCloser
	var send *json.Encoder
	var recv *json.Decoder
	launch := func() {
		t.Helper()
		child := exec.CommandContext(ctx, path)
		child.Dir = dir
		child.Env = []string{"GOMAXPROCS=2"}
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
	match := func(n *node, r chainReply) {
		t.Helper()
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
		stdin.Close()
		if cmd.Wait() == nil {
			t.Fatal("expected forced exit")
		}
		cmd = nil
		launch()
		restored := ask(chainCommand{Op: "status"}, "")
		match(n, restored)
		if !chainPool(restored.Pool, before.Pool) || restored.Downloaded != 0 {
			t.Fatal("offline pool recovery")
		}
		synced := syncFrom(n)
		match(n, synced)
		if synced.Downloaded != 0 || !chainPool(synced.Pool, before.Pool) {
			t.Fatal("redundant download")
		}
		t.Logf("offline recovery at %d, %d pool entries, no block redownload", restored.Height, len(restored.Pool))
	}
	submit := func(n *node, tx nativeTx) string {
		t.Helper()
		var id string
		n.must(t, "sendrawtransaction", &id, hex.EncodeToString(tx.wire))
		return id
	}
	initial := syncFrom(a)
	match(a, initial)
	if initial.Downloaded != 62 || initial.Height != 62 || initial.Detached != 0 || len(initial.Pool) != 0 {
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
	firstID := submit(a, first)
	got := ask(chainCommand{Op: "receive"}, "")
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
	for _, tx := range toRelay {
		want = append(want, chainTxID(tx))
		got = ask(chainCommand{Op: "admit", Raw: tx.wire}, "")
		if !chainPool(got.Pool, want) || inPool(t, a, chainTxID(tx)) {
			t.Fatal("local admission")
		}
	}
	if deep {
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
	if confirmed.Downloaded != 1 || confirmed.LastTxs != 1+len(want) || len(confirmed.Pool) != 0 {
		t.Fatal("multi-transaction witness block")
	}
	t.Logf("Core to DogeGo and back: exact witness bytes, %d transactions, pool eviction", confirmed.LastTxs)
	mineBlocks(t, a, depth-1, 1)
	extended := syncFrom(a)
	match(a, extended)
	if extended.Downloaded != depth-1 {
		t.Fatal("extension redownloaded shared history")
	}
	if deep {
		restart(a, extended)
	}
	otherID := submit(b, conflict)
	side := mineBlocks(t, b, depth, 1)
	tie := syncFrom(b)
	match(a, tie)
	if tie.Downloaded != depth || tie.Detached != 0 || !chainDigestEqual(tie.Candidate, side[depth-1]) || chainDigestEqual(tie.Tip, tie.Candidate) {
		t.Fatalf("equal-work fork: downloaded %d, detached %d", tie.Downloaded, tie.Detached)
	}
	tip := mineBlocks(t, b, 1, 1)[0]
	winner := syncFrom(b)
	match(b, winner)
	if winner.Downloaded != 1 || winner.Detached != depth || !chainPool(winner.Pool, survivorIDs) {
		t.Fatalf("fork switch: downloaded %d, detached %d, pool size %d", winner.Downloaded, winner.Detached, len(winner.Pool))
	}
	t.Logf("validated %d competing blocks at equal work, downloaded %d new block to switch", tie.Downloaded, winner.Downloaded)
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
	if last.Downloaded != 1 || last.LastTxs != 1+len(survivors) || last.Height != 64+depth || len(last.Pool) != 0 || inPool(t, a, secondID) {
		t.Fatal("reconfirmation")
	}
	if deep {
		restart(b, last)
	}
	t.Logf("DogeGo/Core reorg: depth %d replaced, %d surviving payments confirmed at %d, all UTXO hashes agree", depth, len(survivors), last.Height)
}
