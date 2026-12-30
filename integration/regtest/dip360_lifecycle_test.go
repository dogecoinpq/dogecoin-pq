package regtest

import (
	"crypto/rand"
	"os"
	"strings"
	"testing"

	"github.com/dogecoinpq/dogecoin-pq/pkg/address"
)

type issuedNative struct {
	hdNativeRecipient
	Index int
}

type pricedNative struct {
	nativePlan
	Fee   int64 `json:"fee_koinu"`
	Rate  int64 `json:"rate_koinu_per_kvb"`
	VSize int64
}

func TestDIP360DynamicLifecycle(t *testing.T) {
	bin := os.Getenv("DOGECOIND_NATIVE_WALLET")
	if bin == "" {
		t.Skip("requires the wallet-enabled overlay")
	}
	const issue, recoverRange = "getnewdip360hdrecipient", "recoverdip360hd"
	const plan, hold, release, send = "plandip360payment", "reservedip360payment", "releasedip360payment", "senddip360hdpayment"
	cfg := options{pq: true, dipVersion: 3, dipLimits: true, wallet: true, custody: true, hdPayments: true, listen: true}
	empty := startNode(t, bin, cfg)
	expectWalletError(t, empty, -32601, issue, 7)
	pass := rand.Text()
	encryptedBackup(t, empty, pass)
	cfg.restore = empty
	cfg.dipDynamic = true
	first := startNode(t, bin, cfg)
	first.must(t, "walletpassphrase", nil, pass, 600)
	first.must(t, "initdip360hd", nil)
	// This backup does not yet contain high-water marks.
	cfg.restore = first
	n := startNode(t, bin, cfg)
	n.must(t, "walletpassphrase", nil, pass, 600)
	first.must(t, recoverRange, nil, 7, 40, 0)
	var sources []hdNativeRecipient
	for i := 40; i < 43; i++ {
		var r issuedNative
		first.must(t, issue, &r, 7)
		if r.Index != i || r.hdNativeRecipient != hdNative(t, first, 3, 7, 0, i) {
			t.Fatal("wrong issued address")
		}
		sources = append(sources, r.hdNativeRecipient)
	}
	dest := hdNative(t, first, 3, 9, 0, 0)
	fundHDNative(t, first, sources)
	var tip string
	first.must(t, "getbestblockhash", &tip)
	n.must(t, "addnode", nil, first.peer, "onetry")
	awaitTip(t, n, tip)
	hdNativeBalance(t, n, 7, 0, 0)
	expectWalletError(t, n, -8, recoverRange, 7, 129, 0)
	n.must(t, recoverRange, nil, 7, 40, 19)
	n.must(t, recoverRange, nil, 7, 0, 0)
	hdNativeBalance(t, n, 7, 12, 12)
	var next issuedNative
	n.must(t, issue, &next, 7)
	if next.Index != 43 {
		t.Fatal("recovery did not discover the suffix")
	}
	// The funding helper fills the old sixteen-slot change window on account 11.
	hdNativeBalance(t, n, 11, 32, 32)
	var expanded pricedNative
	n.must(t, plan, &expanded, 11, [][]any{{dest.Address, dest.ID, 2 * testCoin}}, testCoin)
	if expanded.Change != testCoin || expanded.Address == "" {
		t.Fatal("did not extend change window")
	}
	rows := [][]any{{dest.Address, dest.ID, 8 * testCoin}}
	cap := map[string]int64{"max_fee_koinu": testCoin}
	var p pricedNative
	n.must(t, plan, &p, 7, rows, cap)
	if len(p.Inputs) != 2 || p.VSize != 2050 || p.Rate <= 0 || p.Fee != (p.Rate*p.VSize+999)/1000 || p.Change != 2*testCoin-p.Fee {
		t.Fatalf("incorrect automatic fee, size=%d rate=%d fee=%d", p.VSize, p.Rate, p.Fee)
	}
	if _, err := address.DecodeDIP360Regtest(p.Address, 3); err != nil {
		t.Fatal("invalid change")
	}
	expectWalletError(t, n, -8, plan, 7, rows, map[string]int64{"max_fee_koinu": p.Fee - 1})
	expectWalletError(t, n, -8, plan, 7, rows, map[string]int64{"max_fee_koinu": testCoin, "other": 1})
	expectWalletError(t, n, -8, hold, 7, rows, p.Fee, p.ID)
	n.must(t, hold, nil, 7, rows, cap, strings.ToUpper(p.ID))
	hdNativeBalance(t, n, 7, 12, 2)
	expectWalletError(t, n, -8, plan, 7, rows, cap)
	expectWalletError(t, n, -8, release, 8, p.ID)
	n = restartWallet(t, n, 62, false)
	expectWalletError(t, n, -13, release, 7, p.ID)
	n.must(t, "walletpassphrase", nil, pass, 600)
	hdNativeBalance(t, n, 7, 12, 2)
	n.must(t, release, nil, 7, p.ID)
	hdNativeBalance(t, n, 7, 12, 12)
	old := p
	n.must(t, plan, &p, 7, rows, cap)
	if old.ID == p.ID || old.Address != p.Address {
		t.Fatal("release did not invalidate the old intent")
	}
	n.must(t, hold, nil, 7, rows, cap, p.ID)
	expectWalletError(t, n, -8, release, 7, old.ID)
	expectWalletError(t, n, -8, send, 7, rows, cap, old.ID)
	n = restartWallet(t, n, 62, true)
	n.must(t, "walletpassphrase", nil, pass, 600)
	hdNativeBalance(t, n, 7, 12, 2)
	var reserved struct {
		Reserved int64 `json:"reserved_koinu"`
	}
	n.must(t, "getdip360hdbalance", &reserved, 7)
	if reserved.Reserved != 10*testCoin {
		t.Fatal("lost input reservations")
	}
	n.must(t, "addnode", nil, first.peer, "onetry")
	// The tip survived restart, so waiting for the existing tip cannot
	// establish that the fresh connection is ready to relay inventory.
	for _, peer := range []*node{n, first} {
		awaitNode(t, "post-restart verack", func() bool {
			var peers []struct {
				Received map[string]int64 `json:"bytesrecv_per_msg"`
			}
			peer.must(t, "getpeerinfo", &peers)
			return len(peers) == 1 && peers[0].Received["verack"] > 0
		})
	}
	var id string
	n.must(t, send, &id, 7, rows, cap, p.ID)
	expectWalletError(t, n, -8, release, 7, p.ID)
	awaitNode(t, "dynamic spend relay", func() bool { return inPool(t, first, id) })
	var wire struct{ VSize int64 }
	first.must(t, "getrawtransaction", &wire, id, 1)
	if wire.VSize != p.VSize {
		t.Fatal("quoted size differs from relayed transaction")
	}
	block := mineBlocks(t, first, 1, 1)[0]
	awaitTip(t, n, block)
	hdNativeBalance(t, n, 9, 8, 8)
	if hdNative(t, n, 3, 7, 1, 19).Address != p.Address {
		t.Fatal("wrong restored change frontier")
	}
	var b struct {
		Next      int   `json:"next_change"`
		Confirmed int64 `json:"confirmed_koinu"`
	}
	n.must(t, "getdip360hdbalance", &b, 7)
	if b.Next != 20 || b.Confirmed != 4*testCoin-p.Fee {
		t.Fatal("change was not recovered")
	}
	n.must(t, "invalidateblock", nil, block)
	n.must(t, "getdip360hdbalance", &b, 7)
	if b.Next != 20 || b.Confirmed != 12*testCoin {
		t.Fatal("rewind reused a change index")
	}
	n.must(t, "reconsiderblock", nil, block)
	n.must(t, recoverRange, nil, 7, 128, 128)
	expectWalletError(t, n, -8, issue, 7)
	t.Logf("DIP360 dynamic: restored 40..42, issued 43, change 19 retained across rollback, clean and forced restart holds, fee=%d rate=%d size=%d", p.Fee, p.Rate, p.VSize)
}
