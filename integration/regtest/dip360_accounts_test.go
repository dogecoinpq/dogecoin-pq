package regtest

import (
	"encoding/binary"
	"encoding/hex"
	"slices"
	"testing"

	"github.com/dogecoinpq/dogecoin-pq/pkg/dip360"
)

type sizedPlan struct {
	pricedNative
	Selection  string
	Witness    int `json:"witness_bytes"`
	Signatures int `json:"signature_bytes"`
}

// Sign both alternatives on independent, disconnected Regtest nodes with
// the same funding block. Neither node is connected to the outside world.
func TestDIP360AccountSelection(t *testing.T) {
	n, pass := durableWallet(t)
	const start, plan, hold, send = "startdip360scan", "plandip360payment", "reservedip360payment", "senddip360hdpayment"
	src := hdNative(t, n, 3, 11, 0, 0)
	parent := fundHDNative(t, n, []hdNativeRecipient{src, hdNative(t, n, 3, 7, 0, 0), hdNative(t, n, 3, 7, 0, 1)})
	dest := hdNative(t, n, 3, 9, 0, 0)
	// Account 11 owns the 6-coin output and sixteen separate 2-coin
	// outputs. Its uncached address discovery shares a pass with account 7.
	for _, bad := range []any{[]int{}, []int{7, 7}, []int{1, 2, 3, 4, 5, 6, 7, 8, 9}, []any{7, -1}, []any{7, "8"}} {
		expectWalletError(t, n, -8, start, bad)
	}
	scan := func(accounts []int, want []int64, read, restored int) string {
		t.Helper()
		var tip, id string
		n.must(t, "getbestblockhash", &tip)
		n.must(t, start, &id, accounts)
		s := scanResult(t, n, id)
		if s.State != "complete" || s.BestBlock != tip || s.Confirmed != nil || !slices.Equal(s.Balances, want) || s.Read != read || s.Restored != restored {
			t.Fatalf("incorrect account snapshot state=%s reads=%d restored=%d", s.State, s.Read, s.Restored)
		}
		return id
	}
	id := scan([]int{11, 7, 9, 2, 3, 4, 5, 6}, []int64{38 * testCoin, 6 * testCoin, 0, 0, 0, 0, 0, 0}, 62, 0)
	scan([]int{7}, []int64{6 * testCoin}, 0, 0)
	expectWalletError(t, n, -8, "getdip360scan", id)
	n = restartWallet(t, n, 62, false)
	n.must(t, "walletpassphrase", nil, pass, 300)
	id = scan([]int{9, 7, 11}, []int64{0, 6 * testCoin, 38 * testCoin}, 0, 62)
	n.must(t, "walletlock", nil)
	n.must(t, "walletpassphrase", nil, pass, 300)
	expectWalletError(t, n, -8, "getdip360scan", id)
	exact := map[string]any{"max_fee_koinu": testCoin}
	few := map[string]any{"max_fee_koinu": testCoin, "selection": "fewest_inputs"}
	rows := [][]any{{dest.Address, dest.ID, testCoin}}
	preview := func(policy any) sizedPlan {
		var p sizedPlan
		n.must(t, plan, &p, 11, rows, policy)
		return p
	}
	a, b := preview(exact), preview(few)
	if a.Rate <= 0 || a.Fee != b.Fee || a.VSize != b.VSize || a.ID == b.ID || len(a.Inputs) != 1 || !slices.Equal(a.Inputs, b.Inputs) {
		t.Fatal("selection policy not bound")
	}
	expectWalletError(t, n, -8, hold, 11, rows, exact, b.ID)
	for _, bad := range []any{"", true, 1, "unknown"} {
		expectWalletError(t, n, -8, plan, 11, rows, map[string]any{"max_fee_koinu": testCoin, "selection": bad})
	}
	wantFee := (a.Rate*2007 + 999) / 1000
	rows[0][2] = 4*testCoin - wantFee
	a, b = preview(exact), preview(few)
	if a.Selection != "exact_first" || len(a.Inputs) != 2 || a.VSize != 2007 || a.Fee != wantFee || a.Change != 0 || a.Witness != 7486 || a.Signatures != 4840 ||
		b.Selection != "fewest_inputs" || len(b.Inputs) != 1 || b.VSize != 1073 || b.Fee != (a.Rate*1073+999)/1000 || b.Fee >= a.Fee || b.Change != 2*testCoin+wantFee-b.Fee || b.Witness != 3744 || b.Signatures != 2420 {
		t.Fatalf("unexpected policy cost %d/%d vB, %d/%d inputs", a.VSize, b.VSize, len(a.Inputs), len(b.Inputs))
	}
	expectWalletError(t, n, -8, plan, 11, rows, map[string]any{"max_fee_koinu": b.Fee - 1, "selection": "fewest_inputs"})
	expectWalletError(t, n, -8, send, 11, rows, few, a.ID)
	copyNode := startNode(t, n.child.Path, options{pq: true, wallet: true, custody: true, dipVersion: 3, hdPayments: true, dipDynamic: true, dipPersist: true, restore: n})
	copyNode.must(t, "walletpassphrase", nil, pass, 300)
	var blocks []string
	for h := 1; h <= 62; h++ {
		var hash string
		n.must(t, "getblockhash", &hash, h)
		blocks = append(blocks, hash)
	}
	transfer(t, n, copyNode, blocks)
	verify := func(node *node, policy any, p sizedPlan) int {
		t.Helper()
		node.must(t, hold, nil, 11, rows, policy, p.ID)
		var txid, raw string
		node.must(t, send, &txid, 11, rows, policy, p.ID)
		node.must(t, "getrawtransaction", &raw, txid)
		wire, err := hex.DecodeString(raw)
		outputs := 1
		if p.Change > 0 {
			outputs++
		}
		if err != nil || len(wire) != 10+41*len(p.Inputs)+43*outputs+p.Witness {
			t.Fatal("incorrect wire size")
		}
		coins := map[dip360.OutPoint]dip360.Coin{}
		h := wireID(t, parent)
		for _, in := range p.Inputs {
			var point dip360.OutPoint
			copy(point[:], h[:])
			binary.LittleEndian.PutUint32(point[32:], in.Vout)
			switch {
			case in.Vout == 0:
				coins[point] = dip360.Coin{Koinu: 6 * testCoin, ScriptPubKey: src.program(t, 3)}
			case in.Vout >= 3 && in.Vout < 19:
				change := hdNative(t, n, 3, 11, 1, int(in.Vout-3))
				coins[point] = dip360.Coin{Koinu: 2 * testCoin, ScriptPubKey: change.program(t, 3)}
			default:
				t.Fatal("unexpected input")
			}
		}
		cost, err := dip360.VerifyTransaction(dip360.ProposedV3, wire, coins, 4_000_000, 28)
		if err != nil || cost.FeeKoinu != uint64(p.Fee) || (cost.Weight+3)/4 != uint64(p.VSize) || cost.Units != uint64(len(p.Inputs)*3) {
			t.Fatal("signed cost mismatch", err)
		}
		return len(wire)
	}
	before, after := verify(copyNode, exact, a), verify(n, few, b)
	mined := mineBlocks(t, n, 1, 1)[0]
	scan([]int{9, 11, 7}, []int64{4*testCoin - wantFee, 32*testCoin + b.Change, 6 * testCoin}, 1, 0)
	n.must(t, "invalidateblock", nil, mined)
	scan([]int{11, 9}, []int64{38 * testCoin, 0}, 0, 0)
	t.Logf("DIP360 same payment: %d -> %d wire bytes, %d -> %d signature bytes, %d -> %d vB, %d -> %d koinu at %d koinu/kvB; eight accounts shared 62 reads, reordered restart and reorg passed", before, after, a.Signatures, b.Signatures, a.VSize, b.VSize, a.Fee, b.Fee, a.Rate)
}
