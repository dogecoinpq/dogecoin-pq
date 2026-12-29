package regtest

import (
	"bytes"
	"context"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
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
	Height, Outputs, Detached, LastTxs int
	Tip, Work, UTXO, Candidate         string
	Pool                               []string
	Received                           []byte
	Error                              string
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
func TestDIP360DogeGoChain(t *testing.T) {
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
	cmd := exec.CommandContext(ctx, path)
	cmd.Dir = t.TempDir()
	cmd.Env = []string{"GOMAXPROCS=2"}
	stdin, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	cmd.Stderr = os.Stderr
	if err = cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() {
		stdin.Close()
		if err := cmd.Wait(); err != nil {
			t.Error("DogeGo node", err)
		}
	}()
	send, recv := json.NewEncoder(stdin), json.NewDecoder(stdout)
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
	submit := func(n *node, tx nativeTx) string {
		t.Helper()
		var id string
		n.must(t, "sendrawtransaction", &id, hex.EncodeToString(tx.wire))
		return id
	}
	initial := syncFrom(a)
	match(a, initial)
	if initial.Height != 62 || initial.Detached != 0 || len(initial.Pool) != 0 {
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
	firstID := submit(a, first)
	got := ask(chainCommand{Op: "receive"}, "")
	if !bytes.Equal(got.Received, first.wire) || len(got.Pool) != 1 || !chainDigestEqual(got.Pool[0], firstID) {
		t.Fatal("Core to DogeGo")
	}
	ask(chainCommand{Op: "admit", Raw: conflict.wire}, "mempool conflict")
	h := hash256(second.stripped)
	slices.Reverse(h[:])
	secondID := hex.EncodeToString(h[:])
	if len(ask(chainCommand{Op: "admit", Raw: second.wire}, "").Pool) != 2 || inPool(t, a, secondID) {
		t.Fatal("local admission")
	}
	relay := func(n *node) {
		ask(chainCommand{Op: "announce", ID: secondID}, "")
		awaitNode(t, "DogeGo relay", func() bool { return inPool(t, n, secondID) })
		var raw string
		n.must(t, "getrawtransaction", &raw, secondID)
		if raw != hex.EncodeToString(second.wire) {
			t.Fatal("witness mismatch")
		}
	}
	relay(a)
	mineBlocks(t, a, 1, 1)
	confirmed := syncFrom(a)
	match(a, confirmed)
	if confirmed.LastTxs != 3 || len(confirmed.Pool) != 0 {
		t.Fatal("multi-transaction witness block")
	}
	t.Log("Core to DogeGo and back: exact witness bytes, three-transaction commitment and pool eviction")
	mineBlocks(t, a, 1, 1)
	match(a, syncFrom(a))
	otherID := submit(b, conflict)
	side := mineBlocks(t, b, 2, 1)
	tie := syncFrom(b)
	match(a, tie)
	if tie.Detached != 0 || !chainDigestEqual(tie.Candidate, side[1]) || chainDigestEqual(tie.Tip, tie.Candidate) {
		t.Fatal("equal-work reorg")
	}
	tip := mineBlocks(t, b, 1, 1)[0]
	winner := syncFrom(b)
	match(b, winner)
	if winner.Detached != 2 || len(winner.Pool) != 1 || !chainDigestEqual(winner.Pool[0], secondID) {
		t.Fatal("wrong fork or resurrected conflict")
	}
	ask(chainCommand{Op: "admit", Raw: first.wire}, "missing, immature or nonfinal input")
	relay(b)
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
	if last.Height != 66 || len(last.Pool) != 0 || inPool(t, a, secondID) {
		t.Fatal("reconfirmation")
	}
	t.Log("DogeGo/Core reorg: equal work retained, depth 2 replaced, conflict dropped, surviving payment relayed and mined, all UTXO hashes agree")
}
