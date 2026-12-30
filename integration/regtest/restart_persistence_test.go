package regtest

import (
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/dogecoinpq/dogecoin-pq/pkg/address"
	"github.com/dogecoinpq/dogecoin-pq/pkg/audit"
	"github.com/dogecoinpq/dogecoin-pq/pkg/hd"
	"github.com/dogecoinpq/dogecoin-pq/pkg/pqc"
	"github.com/dogecoinpq/dogecoin-pq/pkg/recovery"
)

func restartMakeDualSlot(t *testing.T, w *recovery.Wallet, branch, index uint32) dualFixture {
	t.Helper()
	ec, pq, err := w.DualKeys(branch, index)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		ec.Zero()
		clear(pq.PrivateKey)
	})
	hash, err := address.PubKeyHash(pq.Algorithm, pq.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	ecHash := audit.Hash160(ec.PubKey().SerializeCompressed())
	spk := append([]byte{37, 'D', 'P', 'Q', 'H', 1}, hash[:]...)
	spk = append(spk, 0x75, 0x6d, 0x6d, 0x6d, 0x6d, 0x76, 0xa9, 20)
	spk = append(spk, ecHash[:]...)
	spk = append(spk, 0x88, 0xac)
	return dualFixture{ec: ec, pq: pq, program: spk, destination: spk}
}

func restartStartNodeInDir(t *testing.T, bin, dir string, wantHeight int, listen bool) *node {
	t.Helper()
	if !filepath.IsAbs(bin) {
		t.Fatal("Core daemon must be an absolute executable path")
	}
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := listener.Addr().(*net.TCPAddr).Port
	var peer string
	if listen {
		p, err := net.Listen("tcp4", "127.0.0.1:0")
		if err != nil {
			listener.Close()
			t.Fatal(err)
		}
		peer = p.Addr().String()
		if err := p.Close(); err != nil {
			listener.Close()
			t.Fatal(err)
		}
	}
	if err := listener.Close(); err != nil {
		t.Fatal(err)
	}
	n := &node{
		peer: peer,
		url:  fmt.Sprintf("http://127.0.0.1:%d", port),
		auth: rand.Text(),
		client: &http.Client{
			Timeout:       10 * time.Second,
			Transport:     &http.Transport{Proxy: nil},
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		},
	}
	if err := os.WriteFile(filepath.Join(dir, "dogecoin.conf"), []byte("rpcuser=regtest\nrpcpassword="+n.auth+"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(bin,
		"-datadir="+dir, "-regtest", "-server", "-disablewallet",
		"-listenonion=0", "-dns=0", "-connect=0", "-dnsseed=0", "-discover=0", "-upnp=0",
		"-rpcbind=127.0.0.1", fmt.Sprintf("-rpcport=%d", port),
		"-pqregtest=1", "-pqdual=1",
	)
	if listen {
		cmd.Args = append(cmd.Args, "-listen=1", "-bind="+peer, "-onlynet=ipv4")
	} else {
		cmd.Args = append(cmd.Args, "-listen=0")
	}
	cmd.Env = []string{"HOME=" + dir, "LANG=C"}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	n.done = done
	go func() { done <- cmd.Wait(); close(done) }()
	ready := false
	t.Cleanup(func() {
		defer n.client.CloseIdleConnections()
		if n.stopped {
			return
		}
		if ready {
			if err := n.call("stop", nil); err != nil {
				t.Errorf("stop restarted test daemon: %v", err)
			}
		} else {
			_ = cmd.Process.Kill()
		}
		select {
		case err := <-done:
			if ready && err != nil {
				t.Errorf("Core exit: %v", err)
			}
		case <-time.After(15 * time.Second):
			_ = cmd.Process.Kill()
			<-done
			t.Error("restarted test daemon did not exit")
		}
	})
	deadline := time.Now().Add(60 * time.Second)
	for time.Now().Before(deadline) {
		select {
		case err := <-done:
			t.Fatalf("daemon exited during startup: %v", err)
		default:
		}
		var info struct {
			Chain  string
			Blocks int
		}
		if n.call("getblockchaininfo", &info) == nil {
			if info.Chain != "regtest" || info.Blocks != wantHeight {
				t.Fatalf("expected regtest height %d, got chain=%q blocks=%d", wantHeight, info.Chain, info.Blocks)
			}
			ready = true
			return n
		}
		time.Sleep(100 * time.Millisecond)
	}
	t.Fatalf("daemon did not become ready at height %d", wantHeight)
	return nil
}

func restartStopNode(t *testing.T, n *node) {
	t.Helper()
	n.must(t, "stop", nil)
	n.stopped = true
	select {
	case err := <-n.done:
		if err != nil {
			t.Fatalf("clean shutdown returned error: %v", err)
		}
	case <-time.After(20 * time.Second):
		t.Fatal("daemon did not exit cleanly after stop")
	}
	n.client.CloseIdleConnections()
}

// TestDualRestartPersistenceAndMempoolReload verifies that an upgraded
// -pqregtest=1 -pqdual=1 node retains confirmed dual-signature UTXOs,
// continues enforcing bad-pq-signature rejection, reloads an unconfirmed
// dual-signature transaction from mempool.dat across clean daemon restarts,
// mines the reloaded transaction into an AuxPoW block, and syncs cleanly to
// a fresh unmodified Dogecoin Core 1.14.9 peer over loopback P2P.
func TestDualRestartPersistenceAndMempoolReload(t *testing.T) {
	bin := os.Getenv("DOGECOIND_PQ")
	stockBin := os.Getenv("DOGECOIND")
	if bin == "" || stockBin == "" {
		t.Skip("set DOGECOIND_PQ and DOGECOIND for restart persistence Regtest")
	}

	w, blob, key, err := recovery.Generate(recovery.Plan{
		Network:   address.Regtest,
		Profile:   recovery.DualRegtest,
		Algorithm: pqc.AlgHybridSecp256k1MLDSA44,
		Counts:    [3]uint32{2, 2},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer w.Close()
	defer clear(blob)
	defer clear(key)

	slot0 := restartMakeDualSlot(t, w, hd.ChangeExternal, 0)
	slot1 := restartMakeDualSlot(t, w, hd.ChangeInternal, 0)
	slot2 := restartMakeDualSlot(t, w, hd.ChangeExternal, 1)

	const ctx = "dogecoin-pq:dual:regtest:v1"
	const fee = int64(100_000_000)

	dir := t.TempDir()

	// Phase 1: Fund slot0 at height 1, mature to height 60, spend slot0 -> slot1, mine AuxPoW block 61.
	n1 := restartStartNodeInDir(t, bin, dir, 0, false)
	var fundBlocks []string
	n1.must(t, "generatedualfixture", &fundBlocks, hex.EncodeToString(slot0.program[6:38])+hex.EncodeToString(slot0.program[46:66]))
	if len(fundBlocks) != 1 {
		t.Fatal("missing funding block")
	}
	var fundBlock struct{ Tx []string }
	n1.must(t, "getblock", &fundBlock, fundBlocks[0], 1)
	fundIDBytes, err := hex.DecodeString(fundBlock.Tx[0])
	if err != nil || len(fundIDBytes) != 32 {
		t.Fatal("invalid funding txid")
	}
	slices.Reverse(fundIDBytes)
	slot0.outpoint = [32]byte(fundIDBytes)
	slot0.destination = slot1.program
	slot0.outputValue = fixtureAmount - fee

	mineBlocks(t, n1, 18, 0)
	mineBlocks(t, n1, 41, 1)

	tx1Raw := slot0.spend(t, slot0.ec, ctx, fixtureAmount)
	var tx1ID string
	n1.must(t, "sendrawtransaction", &tx1ID, hex.EncodeToString(tx1Raw))
	mined61 := mineBlocks(t, n1, 1, 1)[0]
	var blk61 struct{ Tx []string }
	n1.must(t, "getblock", &blk61, mined61, 1)
	if !slices.Contains(blk61.Tx, tx1ID) {
		t.Fatal("tx1 missing from block 61")
	}
	restartStopNode(t, n1)
	t.Log("phase 1: confirmed tx1 at height 61 and cleanly stopped node")

	// Phase 2: Restart on the same datadir, verify persisted state & rule enforcement,
	// submit unconfirmed tx2 (slot1 -> slot2) into mempool, and stop cleanly to flush mempool.dat.
	n2 := restartStartNodeInDir(t, bin, dir, 61, false)
	var tip61 string
	n2.must(t, "getbestblockhash", &tip61)
	if tip61 != mined61 {
		t.Fatalf("restarted tip = %s, want %s", tip61, mined61)
	}
	var utxo1 struct {
		Confirmations int
		ScriptPubKey  struct{ Hex string }
	}
	n2.must(t, "gettxout", &utxo1, tx1ID, 0, false)
	if utxo1.Confirmations != 1 || utxo1.ScriptPubKey.Hex != hex.EncodeToString(slot1.program) {
		t.Fatal("restarted node lost confirmed dual UTXO")
	}

	tx1Bytes, err := hex.DecodeString(tx1ID)
	if err != nil || len(tx1Bytes) != 32 {
		t.Fatal("invalid tx1ID")
	}
	slices.Reverse(tx1Bytes)
	slot1.outpoint = [32]byte(tx1Bytes)
	slot1.destination = slot2.program
	slot1.outputValue = slot0.outputValue - fee

	// Rule enforcement MUST remain active across restart.
	badTx2 := slot1.spend(t, slot1.ec, "dogecoin-pq:tx:v3:regtest", slot0.outputValue)
	rejectSpend(t, n2, badTx2, "bad-pq-signature")

	tx2Raw := slot1.spend(t, slot1.ec, ctx, slot0.outputValue)
	var tx2ID string
	n2.must(t, "sendrawtransaction", &tx2ID, hex.EncodeToString(tx2Raw))
	if !inPool(t, n2, tx2ID) {
		t.Fatal("tx2 missing from mempool before second restart")
	}
	restartStopNode(t, n2)
	t.Log("phase 2: verified post-restart rejection, admitted tx2 to mempool, and stopped cleanly")

	// Phase 3: Second restart on the same datadir — verify mempool.dat reloads & re-validates tx2,
	// mine AuxPoW block 62, and sync a fresh stock Core 1.14.9 peer via IBD over loopback P2P.
	n3 := restartStartNodeInDir(t, bin, dir, 61, true)
	awaitNode(t, "mempool.dat reload of dual tx2", func() bool { return inPool(t, n3, tx2ID) })
	mined62 := mineBlocks(t, n3, 1, 1)[0]
	var blk62 struct{ Tx []string }
	n3.must(t, "getblock", &blk62, mined62, 1)
	if !slices.Contains(blk62.Tx, tx2ID) || inPool(t, n3, tx2ID) {
		t.Fatal("reloaded tx2 failed to confirm in block 62")
	}
	t.Log("phase 3: mempool.dat reloaded dual tx2 across restart and mined AuxPoW block 62")

	stock := startNode(t, stockBin, options{})
	stock.must(t, "addnode", nil, n3.peer, "onetry")
	awaitTip(t, stock, mined62)
	var utxo2 struct {
		Confirmations int
		ScriptPubKey  struct{ Hex string }
	}
	stock.must(t, "gettxout", &utxo2, tx2ID, 0, false)
	if utxo2.Confirmations != 1 || utxo2.ScriptPubKey.Hex != hex.EncodeToString(slot2.program) {
		t.Fatal("fresh stock peer UTXO mismatch at height 62")
	}
	t.Log("phase 4: fresh stock Core 1.14.9 peer synced height 0..62 from restarted upgraded node")
}
