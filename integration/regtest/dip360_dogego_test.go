package regtest

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/netip"
	"os"
	"os/exec"
	"slices"
	"testing"
	"time"
)

// A separate DogeGo test process talks only to this disposable Core node.
// Core sees the signed child exclusively via P2P. RPC provides independent
// block anchors, not the peer's spent outputs or confirmation bytes.
func TestDIP360DogeGoRelay(t *testing.T) {
	peer := os.Getenv("DIP360_PEER")
	if peer == "" {
		t.Skip("requires pinned DogeGo test peer")
	}
	bin := os.Getenv("DOGECOIND_PQ")
	if bin == "" {
		t.Fatal("missing Regtest daemon")
	}
	n := startNode(t, bin, options{pq: true, dipVersion: 3, listen: true, wallet: true})
	history, coins := fundNativeSchemes(t, n, 3, []byte{1, 2})
	spend := nativeSpend(t, coins, 1, 1)
	h := hash256(spend.stripped)
	slices.Reverse(h[:])
	id := hex.EncodeToString(h[:])
	type anchor struct{ ID, Checksum [32]byte }
	pin := func(hash string) anchor {
		var raw string
		n.must(t, "getblock", &raw, hash, 0)
		b, err := hex.DecodeString(raw)
		if err != nil {
			t.Fatal(err)
		}
		return anchor{wireID(t, hash), sha256.Sum256(b)}
	}
	addr := netip.MustParseAddrPort(n.peer)
	if !addr.Addr().IsLoopback() {
		t.Fatal("loopback required")
	}
	funding := pin(history[len(history)-1])
	run := func(mined *anchor) {
		t.Helper()
		req, err := json.Marshal(struct {
			Port    uint16
			Spend   []byte
			Funding anchor
			Mined   *anchor
		}{addr.Port(), spend.wire, funding, mined})
		if err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		cmd := exec.CommandContext(ctx, peer, "-test.run=^TestDogeGoPeer$", "-test.v")
		cmd.Env = []string{"DIP360_TEST_PEER=1"}
		cmd.Stdin = bytes.NewReader(req)
		output, err := cmd.CombinedOutput()
		if err != nil || !bytes.Contains(output, []byte("--- PASS: TestDogeGoPeer ")) {
			t.Fatalf("peer failed: %v %s", err, output)
		}
		t.Log(string(output))
	}
	if inPool(t, n, id) {
		t.Fatal("already in pool")
	}
	run(nil)
	awaitNode(t, "DogeGo to Core", func() bool { return inPool(t, n, id) })
	var raw string
	n.must(t, "getrawtransaction", &raw, id)
	if raw != hex.EncodeToString(spend.wire) {
		t.Fatal("wrong mempool witness")
	}
	mined := pin(mineBlocks(t, n, 1, 1)[0])
	run(&mined)
	if inPool(t, n, id) {
		t.Fatal("stale mempool entry")
	}
	for i, c := range coins {
		checkCoin(t, n, id, i, c.script, 9)
	}
	t.Log("DIP360 DogeGo/Core: funding block, verified inv/getdata/tx, mempool, confirmed witness block and two outputs")
}
