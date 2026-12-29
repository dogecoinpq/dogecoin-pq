package regtest

import (
	"bytes"
	"crypto/rand"
	"encoding/binary"
	"encoding/hex"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

type paymentRequest struct {
	Script string `json:"script"`
	ID     string `json:"recipient_id"`
	Amount int64  `json:"amount_koinu"`
}

type selectedPayment struct {
	ID           string `json:"plan_id"`
	Unsigned     string `json:"unsigned_hex"`
	Signed       string `json:"signed_hex"`
	ChangeScript string `json:"change_script"`
	ChangeVout   *int   `json:"change_vout"`
	ChangeIndex  *int   `json:"change_index"`
	Fee          int64  `json:"fee_koinu"`
	Rate         int64  `json:"rate_koinu_per_kb"`
	Limit        int    `json:"max_bytes"`
	Change       int64  `json:"change_koinu"`
	Inputs       []struct {
		Txid string
		Vout int
	}
}

type discoveredAccount struct {
	Source     string `json:"index_source"`
	BlocksRead *int   `json:"blocks_read"`
	Outputs    []struct {
		Reserved bool
		Owner    string `json:"reservation_id"`
	}

	Seen      [][]int `json:"seen_paths"`
	Confirmed int64   `json:"confirmed_koinu"`
	Available int64   `json:"available_koinu"`
}

func discover(t *testing.T, n *node, account int, confirmed, available int64) discoveredAccount {
	t.Helper()
	var d discoveredAccount
	n.must(t, "discoverdualhd", &d, account)
	if d.Confirmed != confirmed || d.Available != available {
		t.Fatal("discovery balance mismatch")
	}
	return d
}

// Independently serialize the two-prevout transaction. For each legacy
// SIGHASH_ALL, only the current input contains the previous output script.
func checkSelectedWire(t *testing.T, p selectedPayment, parent string, prev [2][]byte, payments []paymentRequest) ([]byte, int) {
	t.Helper()
	le := binary.LittleEndian
	id := wireID(t, parent)
	wire := func(scripts [2][]byte) []byte {
		b := le.AppendUint32(nil, 2)
		b = append(b, 2)
		for i, s := range scripts {
			b = append(b, id[:]...)
			b = le.AppendUint32(b, uint32(i))
			if len(s) < 253 {
				b = append(b, byte(len(s)))
			} else {
				b = le.AppendUint16(append(b, 253), uint16(len(s)))
			}
			b = append(b, s...)
			b = le.AppendUint32(b, 0xffffffff)
		}
		b = append(b, 3)
		if p.ChangeVout == nil || *p.ChangeVout < 0 || *p.ChangeVout > len(payments) {
			t.Fatal("invalid change position")
		}
		outs := slices.Insert(slices.Clone(payments), *p.ChangeVout, paymentRequest{Script: p.ChangeScript, Amount: p.Change})
		for _, out := range outs {
			script, err := hex.DecodeString(out.Script)
			if err != nil || len(script) != 68 {
				t.Fatal("expected dual output")
			}
			b = le.AppendUint64(b, uint64(out.Amount))
			b = append(b, 68)
			b = append(b, script...)
		}
		return le.AppendUint32(b, 0)
	}
	if hex.EncodeToString(wire([2][]byte{})) != p.Unsigned {
		t.Fatal("unexpected unsigned bytes")
	}
	tx, err := hex.DecodeString(p.Signed)
	if err != nil || len(tx) > p.Limit {
		t.Fatal("invalid signed size")
	}
	var proofs [2][]byte
	offset, second := 5, 0
	for i, value := range []int64{migrated, 10 * testCoin} {
		offset += 36
		if offset+3 > len(tx) || tx[offset] != 253 {
			t.Fatal("missing script size")
		}
		size := int(le.Uint16(tx[offset+1:]))
		offset += 3
		if size < 3800 || offset+size > len(tx) {
			t.Fatal("bad script size")
		}
		proofs[i] = tx[offset : offset+size]
		var scripts [2][]byte
		scripts[i] = prev[i]
		verifyDualInput(t, proofs[i], prev[i], value, hash256(le.AppendUint32(wire(scripts), 1)))
		if i == 1 {
			second = offset + 150
		}
		offset += size + 4
	}
	if !bytes.Equal(tx, wire(proofs)) {
		t.Fatal("unexpected signed bytes")
	}
	return tx, second
}

func newSelectionWallet(t *testing.T, bin string, opts options, zeroDust bool) (*node, string) {
	t.Helper()
	plain := startNode(t, bin, opts)
	pass := rand.Text()
	encryptedBackup(t, plain, pass)
	cfg := opts
	cfg.restore = plain
	cfg.zeroDust = zeroDust
	w := startNode(t, bin, cfg)
	w.must(t, "walletpassphrase", nil, pass, 300)
	w.must(t, "initdualhd", nil)
	return w, pass
}

func TestAutomaticDualPayment(t *testing.T) {
	bin := os.Getenv("DOGECOIND_NATIVE_WALLET")
	if bin == "" {
		t.Skip("requires the wallet-enabled Regtest overlay")
	}
	old := startNode(t, bin, options{wallet: true, pq: true, dual: true, custody: true, hdPayments: true})
	for _, method := range []string{"discoverdualhd", "plandualpayment", "signdualplan", "releasedualinputs", "getdualreservation", "retiredualinputs", "cleardualindex", "startdualscan", "getdualscan", "canceldualscan", "startdualbatch", "resumedualscan", "savedualscan", "restoredualscan", "discarddualcheckpoint", "startdualautoscan", "restoredualautoscan", "restoredualbatch", "discarddualautoscan"} {
		expectWalletError(t, old, -32601, method)
	}
	opts := options{wallet: true, pq: true, dual: true, custody: true, hdPayments: true, multiDual: true}
	issuer, pass := newSelectionWallet(t, bin, opts, true)
	bob, _ := newSelectionWallet(t, bin, opts, false)
	var src string
	issuer.must(t, "getnewaddress", &src)
	issuer.must(t, "backupwallet", nil, backupName)
	first := paymentTarget(t, issuer, []int{7, 0, 257})
	second := paymentTarget(t, issuer, []int{7, 1, 0})
	r1 := paymentTarget(t, bob, []int{41, 0, 0})
	r2 := paymentTarget(t, bob, []int{41, 0, 2047})
	var history []string
	issuer.must(t, "generatetoaddress", &history, 1, src, 1000000, 0)
	var block struct{ Tx []string }
	issuer.must(t, "getblock", &block, history[0], 1)
	history = append(history, mineBlocks(t, issuer, 18, 0)...)
	history = append(history, mineBlocks(t, issuer, 42, 1)...)
	prev := [2][]byte{first.checked(t), second.checked(t)}
	funding := migrationTemplate(wireID(t, block.Tx[0]), prev[0], prev[1])
	var parent string
	issuer.must(t, "sendrawtransaction", &parent, signLegacy(t, issuer, funding))
	history = append(history, mineBlocks(t, issuer, 1, 1)...)
	cfg := opts
	cfg.restore = issuer
	cfg.savedBackup = true
	alice := startNode(t, bin, cfg)
	stock := startCore(t)
	for _, peer := range []*node{alice, bob, old, stock} {
		transfer(t, issuer, peer, history)
	}
	expectWalletError(t, alice, -13, "discoverdualhd", 7)
	alice.must(t, "walletpassphrase", nil, pass, 300)
	const total = migrated + 10*testCoin
	d := discover(t, alice, 7, total, total)
	checkReads := func(d discoveredAccount, want int) {
		t.Helper()
		if d.BlocksRead == nil || *d.BlocksRead != want {
			t.Fatalf("expected %d new block reads", want)
		}
	}
	checkSource := func(d discoveredAccount, source string, reads int) {
		t.Helper()
		checkReads(d, reads)
		if d.Source != source {
			t.Fatalf("index loaded from %q, expected %q", d.Source, source)
		}
	}
	checkSource(d, "derived", len(history))
	checkSource(discover(t, alice, 7, total, total), "memory", 0)
	alice.must(t, "walletlock", nil)
	expectWalletError(t, alice, -13, "cleardualindex")
	alice.must(t, "walletpassphrase", nil, pass, 4)
	checkSource(discover(t, alice, 7, total, total), "wallet", len(history))
	awaitNode(t, "timed wallet lock", func() bool {
		var info struct {
			Until *int64 `json:"unlocked_until"`
		}
		alice.must(t, "getwalletinfo", &info)
		return info.Until != nil && *info.Until == 0
	})
	expectWalletError(t, alice, -13, "discoverdualhd", 7)
	alice.must(t, "walletpassphrase", nil, pass, 300)
	checkSource(discover(t, alice, 7, total, total), "wallet", len(history))
	t.Log("manual and timed lock both evicted memory and reloaded the wallet index")
	if len(d.Seen) != 2 || !slices.Equal(d.Seen[0], []int{0, 257}) || !slices.Equal(d.Seen[1], []int{1, 0}) {
		t.Fatal("wrong HD discovery")
	}
	const plan, sign = "plandualpayment", "signdualplan"
	const cap = testCoin
	requests := []paymentRequest{{r1.Script, r1.ID, migrated}, {r2.Script, r2.ID, 2 * testCoin}}
	for _, bad := range [][]paymentRequest{nil, {requests[0], requests[0]}, {{r1.Script, r2.ID, testCoin}}, {{r1.Script, r1.ID, 1}}, {{r1.Script, r1.ID, 1 << 62}}} {
		expectWalletError(t, alice, -8, plan, 7, bad, cap)
	}
	expectWalletError(t, alice, -8, plan, 7, requests, 1)
	var single selectedPayment
	small := []paymentRequest{{r1.Script, r1.ID, testCoin}}
	alice.must(t, plan, &single, 7, small, cap)
	if len(single.Inputs) != 1 || single.Inputs[0].Vout != 1 || single.Change != 9*testCoin-single.Fee {
		t.Fatal("smallest single coin not selected")
	}
	exact := []paymentRequest{{r1.Script, r1.ID, 10*testCoin - (single.Rate*(10+3907+77)+999)/1000}}
	var noChange selectedPayment
	alice.must(t, plan, &noChange, 7, exact, cap)
	if noChange.ChangeVout != nil || noChange.ChangeIndex != nil || noChange.Change != 0 || noChange.Fee+exact[0].Amount != 10*testCoin || len(noChange.Inputs) != 1 {
		t.Fatal("exact payment produced change")
	}
	// No change output exists to serialize competing calls. Only the
	// durable input hold can prevent returning two sets of signed bytes.
	const release = "releasedualinputs"
	start := make(chan struct{})
	outcomes := make(chan error, 2)
	for i := 0; i < 2; i++ {
		go func() { <-start; outcomes <- alice.call(sign, nil, 7, exact, cap, noChange.ID) }()
	}
	close(start)
	successes := 0
	for i := 0; i < 2; i++ {
		if err := <-outcomes; err == nil {
			successes++
		} else if e, ok := err.(*rpcError); !ok || e.Code != -8 {
			t.Fatalf("unexpected signing result: %v", err)
		}
	}
	if successes != 1 {
		t.Fatal("competing exact-payment signatures")
	}
	held := discover(t, alice, 7, total, migrated)
	if len(held.Outputs) != 2 || !held.Outputs[1].Reserved || held.Outputs[1].Owner != noChange.ID {
		t.Fatal("missing exact payment hold")
	}
	expectWalletError(t, alice, -8, release, noChange.ID, false)
	expectWalletError(t, alice, -8, release, strings.Repeat("0", 64), true)
	alice.must(t, release, nil, noChange.ID, true)
	expectWalletError(t, alice, -8, release, noChange.ID, true)
	expectWalletError(t, alice, -8, sign, 7, exact, cap, noChange.ID)
	checkReads(discover(t, alice, 7, total, total), 0)
	// Even with every dust threshold at zero, a remainder equal to the
	// estimated two-output fee must not create an unreserved zero output.
	boundary := []paymentRequest{{r1.Script, r1.ID, 10*testCoin - single.Fee}}
	var zero selectedPayment
	issuer.must(t, plan, &zero, 7, boundary, cap)
	if zero.Limit != 10+3907+77 || zero.Change != 0 || zero.ChangeIndex != nil || zero.Fee != single.Fee {
		t.Fatalf("zero-dust boundary: max bytes %d, change %d, fee %d", zero.Limit, zero.Change, zero.Fee)
	}
	var p selectedPayment
	alice.must(t, plan, &p, 7, requests, cap)
	if p.Signed != "" || p.Rate <= 0 || p.Limit != 10+2*3907+3*77 || p.Fee != (int64(p.Limit)*p.Rate+999)/1000 ||
		len(p.Inputs) != 2 || p.Change != 8*testCoin-p.Fee || p.ChangeIndex == nil || *p.ChangeIndex != 1 ||
		p.ChangeScript != paymentTarget(t, alice, []int{7, 1, 1}).Script {
		t.Fatal("unexpected fee, selection or change")
	}
	altered := slices.Clone(requests)
	altered[0].Amount--
	expectWalletError(t, alice, -8, sign, 7, altered, cap, p.ID)
	coins := []map[string]any{{"txid": parent, "vout": 1}}
	alice.must(t, "lockunspent", nil, false, coins)
	expectWalletError(t, alice, -8, sign, 7, requests, cap, p.ID)
	alice.must(t, "lockunspent", nil, true, coins)
	var signed selectedPayment
	alice.must(t, sign, &signed, 7, requests, cap, strings.ToUpper(p.ID))
	if signed.ID != p.ID || signed.Unsigned != p.Unsigned || signed.ChangeVout == nil || p.ChangeVout == nil || *signed.ChangeVout != *p.ChangeVout {
		t.Fatal("signed a different plan")
	}
	raw, pos := checkSelectedWire(t, signed, parent, prev, requests)
	expectWalletError(t, alice, -8, sign, 7, requests, cap, p.ID)
	const status, retire = "getdualreservation", "retiredualinputs"
	type snapshot struct {
		Archive int `json:"archive_bytes"`
		State   string
		Tip     string `json:"bestblock"`
		Depth   int    `json:"confirmations"`
		Retire  bool   `json:"can_retire"`
		Txid    string
	}
	inspect := func(n *node, want string, depth int) snapshot {
		t.Helper()
		var st snapshot
		n.must(t, status, &st, p.ID)
		if st.State != want || st.Depth != depth || st.Retire != (want == "confirmed" && depth >= 6) || len(st.Txid) != 64 || len(st.Tip) != 64 {
			t.Fatalf("reservation state %s depth %d, expected %s depth %d", st.State, st.Depth, want, depth)
		}
		return st
	}
	initial := inspect(alice, "held", 0)
	expectWalletError(t, alice, -8, retire, p.ID, initial.Tip, true)
	held = discover(t, alice, 7, total, 0)
	if len(held.Outputs) != 2 {
		t.Fatal("missing held inputs")
	}
	for _, out := range held.Outputs {
		if !out.Reserved || out.Owner != p.ID {
			t.Fatal("partial reservation")
		}
	}
	checkRange(t, alice, []int{7, 0, 257}, 1, migrated, 0, parent, 257, false, false)
	expectWalletError(t, alice, -8, "signdualpayment", parent, 0, []int{7, 0, 257}, r1.Script, r1.ID, migrated, testCoin)
	alice.must(t, "backupwallet", nil, backupName)
	saved := opts
	saved.restore = alice
	saved.savedBackup = true
	clone := startNode(t, bin, saved)
	transfer(t, alice, clone, history)
	expectWalletError(t, clone, -13, release, p.ID, true)
	expectWalletError(t, clone, -13, status, p.ID)
	clone.must(t, "walletpassphrase", nil, pass, 300)
	checkSource(discover(t, clone, 7, total, 0), "wallet", len(history))
	if inspect(clone, "held", 0) != initial {
		t.Fatal("restored reservation differs")
	}
	// Corrupt only a second copy of this synthetic encrypted backup.
	// An invalid index must never be used to infer a zero balance.
	clone.must(t, "backupwallet", nil, backupName)
	snapshotBytes, err := os.ReadFile(filepath.Join(clone.backupDir, backupName))
	if err != nil {
		t.Fatal(err)
	}
	marker := []byte("DPQ-INDX-v1\x00")
	changed := 0
	for rest := snapshotBytes; ; {
		pos := bytes.Index(rest, marker)
		if pos < 0 {
			break
		}
		rest = rest[pos+len(marker):]
		if len(rest) < 13 {
			t.Fatal("truncated wallet record")
		}
		changed++
		if changed == 16 {
			rest[12] ^= 1
		}
	}
	if changed < 16 {
		t.Fatal("missing address index shards")
	}
	damaged := &node{backupDir: t.TempDir(), stopped: true}
	if err := os.WriteFile(filepath.Join(damaged.backupDir, backupName), snapshotBytes, 0600); err != nil {
		t.Fatal(err)
	}
	clear(snapshotBytes)
	repairOpts := opts
	repairOpts.restore = damaged
	repaired := startNode(t, bin, repairOpts)
	transfer(t, alice, repaired, history)
	repaired.must(t, "walletpassphrase", nil, pass, 300)
	expectWalletError(t, repaired, -4, "discoverdualhd", 7)
	expectWalletError(t, repaired, -4, plan, 7, requests, cap)
	// The damaged value can occur anywhere in the database. Only its
	// scoped job should fail, while both full-account operations above fail.
	failures := 0
	for shard := 0; shard < 16; shard++ {
		var jobs []string
		repaired.must(t, "startdualbatch", &jobs, []int{7}, 4096, shard)
		awaitNode(t, "scoped authentication", func() bool {
			var page scanPage
			repaired.must(t, "getdualscan", &page, jobs[0], 0)
			switch page.State {
			case "running":
				return false
			case "failed":
				failures++
				if page.Outputs != nil || page.Confirmed != nil {
					t.Fatal("failed shard exposed results")
				}
			case "complete":
				if page.Pages != 1 || page.Shard == nil || *page.Shard != shard || page.Source != "wallet" {
					t.Fatal("unexpected scoped index load")
				}
			default:
				t.Fatal("unexpected shard state")
			}
			return true
		})
	}
	if failures != 1 {
		t.Fatalf("expected one damaged page, got %d", failures)
	}
	t.Log("one damaged shard rejected independently, 15 authenticated pages readable")
	repaired.must(t, "cleardualindex", nil)
	checkSource(discover(t, repaired, 7, total, 0), "derived", len(history))
	if inspect(repaired, "held", 0) != initial {
		t.Fatal("index repair affected input holds")
	}
	// A different wallet copy spends just one of the reserved inputs.
	var competing string
	issuer.must(t, "signdualpayment", &competing, parent, 1, []int{7, 1, 0}, r1.Script, r1.ID, 10*testCoin, testCoin)
	repaired.must(t, "sendrawtransaction", nil, competing)
	inspect(repaired, "blocked", 0)
	expectWalletError(t, repaired, -8, release, p.ID, true)
	mineBlocks(t, repaired, 1, 1)
	conflict := inspect(repaired, "conflicted", 0)
	expectWalletError(t, repaired, -8, retire, p.ID, conflict.Tip, true)
	discover(t, repaired, 7, migrated, 0)
	t.Log("damaged index refused, rebuild preserved both holds, competing spend blocked release and retirement")
	clone.must(t, "cleardualindex", nil)
	checkSource(discover(t, clone, 7, total, 0), "derived", len(history))
	clone.must(t, release, nil, p.ID, true)
	expectWalletError(t, clone, -8, status, p.ID)
	var replacement selectedPayment
	clone.must(t, plan, &replacement, 7, requests, cap)
	if replacement.ChangeIndex == nil || *replacement.ChangeIndex != 2 || replacement.ID == p.ID {
		t.Fatal("released change was reused")
	}
	bad := bytes.Clone(raw)
	bad[pos] ^= 1
	rejectSpend(t, alice, bad, "bad-pq-signature")
	rejectSpend(t, old, raw, "bad-pq-shape")
	var pool []string
	alice.must(t, "getrawmempool", &pool)
	if len(pool) != 0 {
		t.Fatal("implicit broadcast")
	}
	var id string
	alice.must(t, "sendrawtransaction", &id, signed.Signed)
	if id != initial.Txid || inspect(alice, "pending", 0).Txid != id {
		t.Fatal("wrong signed transaction id")
	}
	expectWalletError(t, alice, -8, release, p.ID, true)
	discover(t, alice, 7, total, 0)
	mined := mineBlocks(t, alice, 1, 1)
	transfer(t, alice, bob, mined)
	transfer(t, alice, stock, mined)
	secondOutput := 1
	if *p.ChangeVout <= 1 {
		secondOutput++
	}
	checkCoin(t, stock, id, secondOutput, r2.checked(t), 2)
	after := discover(t, alice, 7, p.Change, p.Change)
	checkReads(after, 1)
	firstTip := inspect(alice, "confirmed", 1).Tip
	expectWalletError(t, alice, -8, retire, p.ID, firstTip, true)
	expectWalletError(t, alice, -8, release, p.ID, true)
	if len(after.Seen) != 3 {
		t.Fatal("spent path history lost")
	}
	incoming := discover(t, bob, 41, migrated+2*testCoin, migrated+2*testCoin)
	if len(incoming.Seen) != 2 || !slices.Equal(incoming.Seen[1], []int{0, 2047}) {
		t.Fatal("missed last recipient")
	}
	alice.must(t, "invalidateblock", nil, mined[0])
	inspect(alice, "pending", 0)
	checkReads(discover(t, alice, 7, total, 0), 0)
	alice.must(t, "reconsiderblock", nil, mined[0])
	checkReads(discover(t, alice, 7, p.Change, p.Change), 1)
	inspect(alice, "confirmed", 1)
	mineBlocks(t, alice, 4, 1)
	fifth := inspect(alice, "confirmed", 5)
	expectWalletError(t, alice, -8, retire, p.ID, fifth.Tip, true)
	mineBlocks(t, alice, 1, 1)
	sixth := inspect(alice, "confirmed", 6)
	expectWalletError(t, alice, -8, retire, p.ID, fifth.Tip, true)
	expectWalletError(t, alice, -8, retire, p.ID, sixth.Tip, false)
	alice.must(t, retire, nil, p.ID, sixth.Tip, true)
	if archived := inspect(alice, "retired", 6); archived.Archive != 112 || archived.Txid != sixth.Txid {
		t.Fatal("expected two inputs with one shared parent and the original spend")
	}
	t.Log("two-input retirement payload compressed from 141 to 112 bytes, excluding DB keys")
	// Restore the retired wallet on a longer fork without that transaction.
	// The legacy signer must see the holds even before discovery runs.
	alice.must(t, "backupwallet", nil, backupName)
	// An invalid repeat mask must fail closed on restore. The separate
	// forward guards still protect the inputs even with an unreadable plan.
	archive, err := os.ReadFile(filepath.Join(alice.backupDir, backupName))
	if err != nil {
		t.Fatal(err)
	}
	spendID := wireID(t, sixth.Txid)
	prefix := append([]byte{0, 1, 2, 2}, spendID[:]...)
	posArchive := bytes.Index(archive, prefix)
	if posArchive < 0 {
		t.Fatal("missing versioned archive")
	}
	archive[posArchive+3] |= 1
	corrupt := &node{backupDir: t.TempDir(), stopped: true}
	if err := os.WriteFile(filepath.Join(corrupt.backupDir, backupName), archive, 0600); err != nil {
		t.Fatal(err)
	}
	clear(archive)
	badOpts := saved
	badOpts.restore = corrupt
	badArchive := startNode(t, bin, badOpts)
	transfer(t, alice, badArchive, history)
	badArchive.must(t, "walletpassphrase", nil, pass, 300)
	expectWalletError(t, badArchive, -4, status, p.ID)
	expectWalletError(t, badArchive, -4, release, p.ID, true)
	discover(t, badArchive, 7, total, 0)
	t.Log("invalid archive mask refused without freeing inputs")
	fork := startNode(t, bin, saved)
	transfer(t, alice, fork, history)
	mineBlocks(t, fork, 7, 1)
	fork.must(t, "walletpassphrase", nil, pass, 300)
	expectWalletError(t, fork, -8, "signdualpayment", parent, 0, []int{7, 0, 257}, r1.Script, r1.ID, migrated, testCoin)
	if restored := inspect(fork, "held", 0); restored.Archive != 112 || restored.Txid != sixth.Txid {
		t.Fatal("lost archived inputs on alternate chain")
	}
	discover(t, fork, 7, total, 0)
	expectWalletError(t, fork, -8, plan, 7, requests, cap)
	fork.must(t, release, nil, p.ID, true)
	discover(t, fork, 7, total, total)
	alice.must(t, "invalidateblock", nil, mined[0])
	inspect(alice, "pending", 0)
	discover(t, alice, 7, total, 0)
	alice.must(t, "reconsiderblock", nil, mined[0])
	inspect(alice, "retired", 6)
	t.Log("six-block disconnect restored pending protection, original branch restored retirement, seven-block alternate fork recovered both holds before discovery")
	expectWalletError(t, alice, -8, retire, p.ID, sixth.Tip, true)
	discover(t, alice, 7, p.Change, p.Change)
	t.Log("held, pending, confirmed, disconnected and reconfirmed; retirement rejected before depth six, with stale tip or missing acknowledgement")
	// Switch to a different block at the same height between calls.
	bob.must(t, "invalidateblock", nil, mined[0])
	alternate := mineBlocks(t, clone, 1, 1)
	transfer(t, clone, bob, alternate)
	checkReads(discover(t, bob, 41, 0, 0), 1)
	// Leave both jobs paused. The test harness requires a clean Core exit.
	var paused []string
	fork.must(t, "startdualbatch", &paused, []int{7, 8}, 1, 0)
	for _, id := range paused {
		waitScan(t, fork, id, "paused")
	}
	t.Logf("restored sparse HD account, verified two dual inputs, two payments and change; %d bytes <= %d, %d koinu fee; stock block and reorg confirmed", len(raw), p.Limit, p.Fee)
}

func TestUpperBoundPaymentRelay(t *testing.T) {
	bin := os.Getenv("DOGECOIND_NATIVE_WALLET")
	if bin == "" || os.Getenv("DOGECOIND") == "" {
		t.Skip("requires stock and wallet-enabled Regtest nodes")
	}
	opts := options{wallet: true, pq: true, dual: true, custody: true, hdPayments: true, multiDual: true, listen: true}
	a, _ := newSelectionWallet(t, bin, opts, false)
	b, _ := newSelectionWallet(t, bin, opts, false)
	var src, change string
	a.must(t, "getnewaddress", &src)
	a.must(t, "getrawchangeaddress", &change)
	var blocks []string
	a.must(t, "generatetoaddress", &blocks, 1, src, 1000000, 0)
	var block struct{ Tx []string }
	a.must(t, "getblock", &block, blocks[0], 1)
	blocks = append(blocks, mineBlocks(t, a, 18, 0)...)
	blocks = append(blocks, mineBlocks(t, a, 42, 1)...)
	le := binary.LittleEndian
	id := wireID(t, block.Tx[0])
	raw := append(le.AppendUint32(nil, 2), 1)
	raw = append(raw, id[:]...)
	raw = le.AppendUint32(raw, 0)
	raw = le.AppendUint32(append(raw, 0), 0xffffffff)
	raw = append(raw, 10)
	var req []paymentRequest
	for i, amount := range []uint64{30, 24, 25, 25, 25, 25, 25, 25, 21} {
		r := paymentTarget(t, a, []int{23, 0, i * 250})
		raw = append(le.AppendUint64(raw, amount*testCoin), 68)
		raw = append(raw, r.checked(t)...)
		dest := paymentTarget(t, b, []int{19, 0, i})
		req = append(req, paymentRequest{dest.Script, dest.ID, 24 * testCoin})
	}
	raw = append(le.AppendUint64(raw, uint64(fixtureAmount-226*testCoin)), 25)
	raw = append(raw, ownedScript(t, a, change)...)
	raw = le.AppendUint32(raw, 0)
	var funding string
	a.must(t, "sendrawtransaction", &funding, signLegacy(t, a, hex.EncodeToString(raw)))
	blocks = append(blocks, mineBlocks(t, a, 1, 1)...)
	const preview, sign = "plandualpayment", "signdualplan"
	const limit = testCoin
	expectWalletError(t, a, -8, preview, 23, req, limit)
	req = req[:8]
	req[0].Amount += 13 * testCoin
	expectWalletError(t, a, -8, preview, 23, req, limit)
	req[0].Amount -= 13 * testCoin
	var plan selectedPayment
	a.must(t, preview, &plan, 23, req, limit)
	if len(plan.Inputs) != 8 || plan.ChangeIndex == nil || *plan.ChangeIndex != 0 || plan.Limit != 10+8*3907+9*77 {
		t.Fatal("wrong maximum shape")
	}
	// Largest-first would include 30 DOGE and create change. Select
	// 24+21 or 25+24+21 and fit the exact fee with no change instead.
	for n, amount := range map[int]int64{2: 45, 3: 70} {
		fee := (plan.Rate*int64(10+3907*n+77) + 999) / 1000
		recipient := req[0]
		recipient.Amount = amount*testCoin - fee
		var exact selectedPayment
		a.must(t, preview, &exact, 23, []paymentRequest{recipient}, fee)
		if len(exact.Inputs) != n || exact.ChangeVout != nil || exact.Fee != fee || exact.Inputs[0].Vout == 0 {
			t.Fatal("missed non-prefix exact match")
		}
	}
	blocks = append(blocks, mineBlocks(t, a, 1, 1)...)
	expectWalletError(t, a, -8, sign, 23, req, limit, plan.ID)
	a.must(t, preview, &plan, 23, req, limit)
	var signed selectedPayment
	a.must(t, sign, &signed, 23, req, limit, plan.ID)
	if signed.ChangeVout == nil || *signed.ChangeVout < 0 || *signed.ChangeVout > 8 {
		t.Fatal("wrong change index")
	}
	discover(t, a, 23, 225*testCoin, 30*testCoin)
	tx, err := hex.DecodeString(signed.Signed)
	if err != nil || len(tx) > plan.Limit || tx[4] != 8 {
		t.Fatal("wrong input count or size")
	}
	off := 5
	var proof int
	for i := 0; i < 8; i++ {
		off += 36
		if tx[off] != 253 {
			t.Fatal("bad input framing")
		}
		proof = off + 3
		off = proof + int(le.Uint16(tx[off+1:])) + 4
	}
	if tx[off] != 9 {
		t.Fatal("wrong output count")
	}
	tx[proof+150] ^= 1
	rejectSpend(t, a, tx, "bad-pq-signature")
	tx[proof+150] ^= 1
	tx[off+10] ^= 1
	rejectSpend(t, a, tx, "bad-pq-shape")
	stock := startNode(t, os.Getenv("DOGECOIND"), options{listen: true})
	tip := blocks[len(blocks)-1]
	stock.must(t, "addnode", nil, a.peer, "onetry")
	awaitTip(t, stock, tip)
	b.must(t, "addnode", nil, stock.peer, "onetry")
	awaitTip(t, b, tip)
	var child string
	a.must(t, "sendrawtransaction", &child, signed.Signed)
	awaitNode(t, "three mempools", func() bool { return inPool(t, a, child) && inPool(t, stock, child) && inPool(t, b, child) })
	mined := mineBlocks(t, b, 1, 1)[0]
	awaitTip(t, stock, mined)
	awaitTip(t, a, mined)
	for _, n := range []*node{a, stock, b} {
		if inPool(t, n, child) {
			t.Fatal("stale pool")
		}
		var out struct{ Confirmations int }
		n.must(t, "gettxout", &out, child, *signed.ChangeVout, false)
		if out.Confirmations != 1 {
			t.Fatal("missing change")
		}
	}
	t.Logf("three mempools and reverse AuxPoW relay confirmed change at output %d", *signed.ChangeVout)
	discover(t, b, 19, 192*testCoin, 192*testCoin)
	discover(t, a, 23, 30*testCoin+plan.Change, 30*testCoin+plan.Change)
	t.Logf("8 inputs + 8 recipients + change confirmed; %d of %d bytes, fee %d koinu; ninth recipient, ninth required input, stale tip, bad last proof and mixed output refused", len(tx), plan.Limit, plan.Fee)
}
