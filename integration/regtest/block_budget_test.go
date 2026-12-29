package regtest

import (
	"encoding/binary"
	"encoding/hex"
	"os"
	"testing"
	"time"
)

// Validators receive only blocks. Giving either one the spends through its
// mempool first could let it skip verification using cached results.
func TestDualBlockVerificationBudget(t *testing.T) {
	bin := os.Getenv("DOGECOIND_NATIVE_WALLET")
	if bin == "" || os.Getenv("DOGECOIND") == "" {
		t.Skip("requires stock and wallet-enabled Core")
	}
	signer, _ := newSelectionWallet(t, bin, options{wallet: true, pq: true, dual: true, custody: true, hdPayments: true, multiDual: true}, false)
	var src string
	signer.must(t, "getnewaddress", &src)
	var history []string
	signer.must(t, "generatetoaddress", &history, 1, src, 1000000, 0)
	var block struct{ Tx []string }
	signer.must(t, "getblock", &block, history[0], 1)
	history = append(history, mineBlocks(t, signer, 18, 0)...)
	history = append(history, mineBlocks(t, signer, 42, 1)...)

	path := []int{7, 0, 0}
	script := paymentTarget(t, signer, path).checked(t)
	dest := paymentTarget(t, signer, []int{8, 0, 0})
	const value = 10 * testCoin
	loads := []int{0, 1, 8, 32, 64}
	count := 0
	for _, n := range loads {
		count += n
	}
	if count >= 252 {
		t.Fatal("fixture requires one-byte output count")
	}
	le := binary.LittleEndian
	id := wireID(t, block.Tx[0])
	raw := append(le.AppendUint32(nil, 2), 1)
	raw = le.AppendUint32(append(raw, id[:]...), 0)
	raw = append(le.AppendUint32(append(raw, 0), 0xffffffff), byte(count+1))
	for i := 0; i < count; i++ {
		raw = append(le.AppendUint64(raw, value), byte(len(script)))
		raw = append(raw, script...)
	}
	raw = append(le.AppendUint64(raw, uint64(fixtureAmount-int64(count)*value-testCoin)), 25)
	raw = le.AppendUint32(append(raw, ownedScript(t, signer, src)...), 0)
	var parent string
	signer.must(t, "sendrawtransaction", &parent, signLegacy(t, signer, hex.EncodeToString(raw)))
	history = append(history, mineBlocks(t, signer, 1, 1)...)
	miner, stock := startCore(t), startCore(t)
	dual := startNode(t, bin, options{pq: true, dual: true, multiDual: true})
	for _, node := range []*node{miner, stock, dual} {
		transfer(t, signer, node, history)
	}
	vout := 0
	for _, n := range loads {
		expected := make(map[string]bool, n)
		for i := 0; i < n; i++ {
			var signed, txid string
			signer.must(t, "signdualpayment", &signed, parent, vout, path, dest.Script, dest.ID, value, testCoin)
			miner.must(t, "sendrawtransaction", &txid, signed)
			expected[txid] = true
			vout++
		}
		hash := mineBlocks(t, miner, 1, 1)[0]
		miner.must(t, "getblock", &block, hash, 1)
		if len(block.Tx) != n+1 {
			t.Fatalf("expected %d spends, got %d", n, len(block.Tx)-1)
		}
		for _, tx := range block.Tx[1:] {
			if !expected[tx] {
				t.Fatal("unexpected or duplicate spend")
			}
			delete(expected, tx)
		}
		var wire string
		miner.must(t, "getblock", &wire, hash, 0)
		for _, v := range []struct {
			name string
			node *node
		}{{"stock", stock}, {"dual", dual}} {
			var result any
			start := time.Now()
			v.node.must(t, "submitblock", &result, wire)
			elapsed := time.Since(start)
			var tip string
			v.node.must(t, "getbestblockhash", &tip)
			if result != nil || tip != hash {
				t.Fatalf("%s rejected load %d: %v", v.name, n, result)
			}
			t.Logf("validator=%s dual_inputs=%d block_bytes=%d submit=%s", v.name, n, len(wire)/2, elapsed)
		}
	}
}
