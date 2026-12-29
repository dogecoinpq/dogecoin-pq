package regtest

import (
	"encoding/binary"
	"encoding/hex"
	"os"
	"testing"
	"time"
)

// Fund distinct HD paths in batches. Report timings without a machine-specific
// threshold. Assert the disk-read budget, balances and fee bounds instead.
func TestHDIndexScale(t *testing.T) {
	bin := os.Getenv("DOGECOIND_NATIVE_WALLET")
	if bin == "" {
		t.Skip("requires the wallet-enabled Regtest overlay")
	}
	opts := options{wallet: true, pq: true, dual: true, custody: true, hdPayments: true, multiDual: true}
	a, _ := newSelectionWallet(t, bin, opts, false)
	var source string
	a.must(t, "getnewaddress", &source)
	change := ownedScript(t, a, source)
	dest := paymentTarget(t, a, []int{8, 0, 0})
	var blocks []string
	a.must(t, "generatetoaddress", &blocks, 1, source, 1000000, 0)
	var first struct{ Tx []string }
	a.must(t, "getblock", &first, blocks[0], 1)
	mineBlocks(t, a, 18, 0)
	mineBlocks(t, a, 42, 1)
	txid, vout, left := first.Tx[0], uint32(0), fixtureAmount
	le := binary.LittleEndian
	const account = 5
	const value = 10 * testCoin
	count := 0
	for _, batch := range []int{128, 384, 512, 1} {
		id := wireID(t, txid)
		raw := append(le.AppendUint32(nil, 2), 1)
		raw = append(raw, id[:]...)
		raw = le.AppendUint32(raw, vout)
		raw = le.AppendUint32(append(raw, 0), 0xffffffff)
		if batch+1 < 253 {
			raw = append(raw, byte(batch+1))
		} else {
			raw = le.AppendUint16(append(raw, 253), uint16(batch+1))
		}
		for i := 0; i < batch; i++ {
			r := paymentTarget(t, a, []int{account, 0, count + i})
			raw = append(le.AppendUint64(raw, value), 68)
			raw = append(raw, r.checked(t)...)
		}
		count += batch
		left -= int64(batch)*value + testCoin
		raw = append(le.AppendUint64(raw, uint64(left)), 25)
		raw = append(raw, change...)
		raw = le.AppendUint32(raw, 0)
		a.must(t, "sendrawtransaction", &txid, signLegacy(t, a, hex.EncodeToString(raw)))
		vout = uint32(batch)
		hash := mineBlocks(t, a, 1, 1)[0]
		pay := []paymentRequest{{dest.Script, dest.ID, 79 * testCoin}}
		if count > 1024 {
			expectWalletError(t, a, -4, "discoverdualhd", account)
			expectWalletError(t, a, -4, "plandualpayment", account, pay, testCoin)
			a.must(t, "invalidateblock", nil, hash)
			d := discover(t, a, account, 1024*value, 1024*value)
			if len(d.Outputs) != 1024 || d.BlocksRead == nil || *d.BlocksRead != 0 {
				t.Fatal("failed to recover after over-limit block")
			}
			t.Log("1,025 confirmed outputs refused for discovery and selection; disconnect restored the 1,024-output view")
			continue
		}
		total := int64(count) * value
		start := time.Now()
		d := discover(t, a, account, total, total)
		scan := time.Since(start)
		reads := 1
		if count == 128 {
			reads = 62
		}
		if d.BlocksRead == nil || *d.BlocksRead != reads || len(d.Seen) != count || len(d.Outputs) != count {
			t.Fatal("incomplete index or redundant reads")
		}
		const runs = 5
		start = time.Now()
		for i := 0; i < runs; i++ {
			warm := discover(t, a, account, total, total)
			if warm.BlocksRead == nil || *warm.BlocksRead != 0 || len(warm.Outputs) != count {
				t.Fatal("unexpected warm scan")
			}
		}
		warmTime := time.Since(start) / runs
		start = time.Now()
		var last string
		for i := 0; i < runs; i++ {
			var plan selectedPayment
			a.must(t, "plandualpayment", &plan, account, pay, testCoin)
			if len(plan.Inputs) != 8 || plan.Change+plan.Fee != testCoin || plan.Fee <= 0 || plan.Change <= 0 || (i != 0 && plan.ID != last) {
				t.Fatal("incorrect or unstable eight-input plan")
			}
			last = plan.ID
		}
		t.Logf("%d distinct UTXOs: %d new blocks, scan %s, warm mean %s, eight-input preview mean %s (%d samples)", count, reads, scan, warmTime, time.Since(start)/runs, runs)
	}
}
