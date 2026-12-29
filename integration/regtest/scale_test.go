package regtest

import (
	"encoding/binary"
	"encoding/hex"
	"os"
	"testing"
	"time"
)

// Cycle through the fixed receive branch in batches. Report timings without a machine-specific
// threshold. Assert the disk-read budget, balances and fee bounds instead.
func TestHDIndexScale(t *testing.T) {
	bin := os.Getenv("DOGECOIND_NATIVE_WALLET")
	if bin == "" {
		t.Skip("requires the wallet-enabled Regtest overlay")
	}
	opts := options{wallet: true, pq: true, dual: true, custody: true, hdPayments: true, multiDual: true}
	a, pass := newSelectionWallet(t, bin, opts, false)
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
	const maximum = 10000
	var targets [][]byte
	for _, batch := range []int{128, 384, 512, 1024, 1024, 1024, 1024, 1024, 1024, 1024, 1024, 784, 1} {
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
			index := (count + i) % 2048
			if index == len(targets) {
				targets = append(targets, paymentTarget(t, a, []int{account, 0, index}).checked(t))
			}
			raw = append(le.AppendUint64(raw, value), 68)
			raw = append(raw, targets[index]...)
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
		if count > 1024 && count < maximum {
			continue
		}
		if count > maximum {
			expectWalletError(t, a, -4, "discoverdualhd", account)
			expectWalletError(t, a, -4, "plandualpayment", account, pay, testCoin)
			var failedID string
			a.must(t, "startdualscan", &failedID, account)
			awaitNode(t, "over-limit scan failure", func() bool {
				var result struct {
					State   string
					Outputs []any
					Count   *int
				}
				a.must(t, "getdualscan", &result, failedID, 0)
				if result.Count != nil || result.Outputs != nil || result.State == "complete" {
					t.Fatal("partial scan escaped")
				}
				return result.State == "failed"
			})
			a.must(t, "invalidateblock", nil, hash)
			d := discover(t, a, account, maximum*value, maximum*value)
			// The failed availability pass retains only complete block matches.
			// Dropping the last block needs no additional disk reads.
			if d.BlocksRead != nil {
				t.Logf("after disconnect: outputs=%d balance=%d reads=%d", len(d.Outputs), d.Available, *d.BlocksRead)
			}
			if len(d.Outputs) != maximum || d.BlocksRead == nil || *d.BlocksRead != 0 {
				t.Fatal("failed to recover after over-limit block")
			}
			t.Log("10,001 confirmed outputs refused for discovery and selection; disconnect restored the 10,000-output view")
			continue
		}
		total := int64(count) * value
		start := time.Now()
		d := discover(t, a, account, total, total)
		scan := time.Since(start)
		reads := 1
		if count == maximum {
			reads = 9
		}
		if count == 128 {
			reads = 62
		}
		if d.BlocksRead == nil || *d.BlocksRead != reads || len(d.Seen) != len(targets) || len(d.Outputs) != count {
			t.Fatal("incomplete index or redundant reads")
		}
		const runs = 3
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
		t.Logf("%d UTXOs: %d new blocks, scan %s, warm mean %s, eight-input preview mean %s (%d samples)", count, reads, scan, warmTime, time.Since(start)/runs, runs)
		if count == maximum {
			checkScanPages(t, a, account, total, hash, pass)
		}
	}
}

func checkScanPages(t *testing.T, n *node, account int, total int64, tip, pass string) {
	t.Helper()
	const start, read, cancel = "startdualscan", "getdualscan", "canceldualscan"
	var id string
	n.must(t, start, &id, account)
	type page struct {
		State     string
		Count     int
		Tip       string `json:"bestblock"`
		Available int64  `json:"available_koinu"`
		Outputs   []struct {
			Txid  string
			Vout  int
			Value int64 `json:"value_koinu"`
		}
	}
	awaitNode(t, "async index scan", func() bool {
		var p page
		n.must(t, read, &p, id, 0)
		if p.State == "failed" {
			t.Fatal("background scan failed")
		}
		return p.State == "complete"
	})
	seen := map[struct {
		Txid string
		Vout int
	}]bool{}
	var sum int64
	for off := 0; off < 10000; off += 256 {
		var p page
		n.must(t, read, &p, id, off)
		if p.State != "complete" || p.Count != 10000 || p.Tip != tip || p.Available != total || len(p.Outputs) != min(256, 10000-off) {
			t.Fatal("bad scan page")
		}
		for _, o := range p.Outputs {
			key := struct {
				Txid string
				Vout int
			}{o.Txid, o.Vout}
			if seen[key] {
				t.Fatal("duplicate outpoint")
			}
			seen[key] = true
			sum += o.Value
		}
	}
	if len(seen) != 10000 || sum != total {
		t.Fatal("incomplete scan")
	}
	expectWalletError(t, n, -8, read, id, 10001)
	n.must(t, "walletlock", nil)
	expectWalletError(t, n, -8, read, id, 0)
	expectWalletError(t, n, -13, start, account)
	n.must(t, "walletpassphrase", nil, pass, 300)
	expectWalletError(t, n, -8, read, id, 0)
	n.must(t, start, &id, account)
	n.must(t, cancel, nil, id)
	expectWalletError(t, n, -8, read, id, 0)
	t.Log("40 asynchronous pages covered 10,000 unique outpoints; lock and cancellation invalidated result handles")
}
