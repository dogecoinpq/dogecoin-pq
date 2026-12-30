package regtest

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/decred/dcrd/dcrec/secp256k1/v4"
	"github.com/decred/dcrd/dcrec/secp256k1/v4/ecdsa"
	"github.com/dogecoinpq/dogecoin-pq/pkg/address"
	"github.com/dogecoinpq/dogecoin-pq/pkg/audit"
	"github.com/dogecoinpq/dogecoin-pq/pkg/hd"
	"github.com/dogecoinpq/dogecoin-pq/pkg/pqc"
	"github.com/dogecoinpq/dogecoin-pq/pkg/recovery"
)

const fixtureAmount = int64(500000 * 100000000)
const blockRewardDestination = "mipcBbFg9gMiCh81Kj8tqqdgoZub1ZJRfn"

type dualFixture struct {
	ec          *secp256k1.PrivateKey
	pq          *pqc.KeyPair
	program     []byte
	outpoint    [32]byte
	destination []byte
	outputValue int64
}

func dualSlot(t *testing.T, w *recovery.Wallet, branch uint32) dualFixture {
	t.Helper()
	ec, pq, err := w.DualKeys(branch, 0)
	if err != nil {
		t.Fatal(err)
	}
	hash, err := address.PubKeyHash(pq.Algorithm, pq.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	ecHash := audit.Hash160(ec.PubKey().SerializeCompressed())
	// Derive the expected program independently of the fixture RPC.
	spk := append([]byte{37, 'D', 'P', 'Q', 'H', 1}, hash[:]...)
	spk = append(spk, 0x75, 0x6d, 0x6d, 0x6d, 0x6d, 0x76, 0xa9, 20)
	spk = append(spk, ecHash[:]...)
	spk = append(spk, 0x88, 0xac)
	return dualFixture{ec: ec, pq: pq, program: spk, destination: spk, outputValue: fixtureAmount - 100000000}
}

func (f dualFixture) retire() {
	f.ec.Zero()
	clear(f.pq.PrivateKey)
}

// Retain only the two public scripts and the two backup artifacts. No original
// signing key survives until the funding transaction is confirmed.
func prepareDual(t *testing.T) ([]byte, func() dualFixture) {
	t.Helper()
	w, blob, key, err := recovery.Generate(recovery.Plan{
		Network: address.Regtest, Profile: recovery.DualRegtest,
		Algorithm: pqc.AlgHybridSecp256k1MLDSA44, Counts: [3]uint32{1, 1},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer clear(key)
	defer clear(blob)
	// An independent P2PQH account deliberately shares the account number
	// and algorithm with the v2 signer. Profile selection must be exact.
	plan := w.Plan()
	plan.Profile = recovery.P2PQH
	pqWallet, pqBlob, pqKey, err := recovery.Generate(plan)
	if err != nil {
		w.Close()
		t.Fatal(err)
	}
	defer pqWallet.Close()
	defer clear(pqKey)
	defer clear(pqBlob)
	defer w.Close()
	expected, pair, err := pqWallet.P2PQHKey(hd.ChangeExternal, 0)
	if err != nil {
		t.Fatal(err)
	}
	clear(pair.PrivateKey)
	backup, recoveryKey, err := recovery.PackMulti([]recovery.AccountSource{
		{Snapshot: pqBlob, Key: pqKey, State: recovery.AccountState{Plan: plan, Next: [3]uint32{1}}},
		{Snapshot: blob, Key: key, State: recovery.AccountState{Plan: w.Plan(), Next: [3]uint32{1, 1}}},
	}, address.Regtest)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { clear(recoveryKey) })
	receive, change := dualSlot(t, w, hd.ChangeExternal), dualSlot(t, w, hd.ChangeInternal)
	spk, next := receive.program, change.program
	receive.retire()
	change.retire()
	if bytes.Equal(spk, next) {
		t.Fatal("reused receive script for change")
	}
	return spk, func() dualFixture {
		t.Helper()
		accounts, err := recovery.RestoreMulti(backup, recoveryKey, address.Regtest)
		if err != nil {
			t.Fatal(err)
		}
		defer accounts.Close()
		states := accounts.States()
		if len(states) != 2 || states[0].Next != [3]uint32{1} || states[1].Next != [3]uint32{1, 1} {
			t.Fatal("restored issuance cursors differ")
		}
		standard, err := accounts.Lookup(recovery.P2PQH, plan.Algorithm, plan.Account)
		if err != nil {
			t.Fatal(err)
		}
		addr, pair, err := standard.P2PQHKey(hd.ChangeExternal, 0)
		if err != nil {
			t.Fatal(err)
		}
		clear(pair.PrivateKey)
		if addr != expected {
			t.Fatal("restored P2PQH account mismatch")
		}
		recovered, err := accounts.Lookup(recovery.DualRegtest, plan.Algorithm, plan.Account)
		if err != nil {
			t.Fatal(err)
		}
		f := dualSlot(t, recovered, hd.ChangeExternal)
		t.Cleanup(f.retire)
		rotated := dualSlot(t, recovered, hd.ChangeInternal)
		defer rotated.retire()
		if !bytes.Equal(f.program, spk) || !bytes.Equal(rotated.program, next) {
			t.Fatal("restored dual receive or change script mismatch")
		}
		f.destination = rotated.program
		t.Log("restored P2PQH address and both dual scripts from one multi-account snapshot after funding")
		return f
	}
}

func fundDual(t *testing.T, n *node) (dualFixture, string) {
	t.Helper()
	spk, restore := prepareDual(t)
	var blocks []string
	n.must(t, "generatedualfixture", &blocks, hex.EncodeToString(spk[6:38])+hex.EncodeToString(spk[46:66]))
	if len(blocks) != 1 {
		t.Fatal("missing dual fixture block")
	}
	var block struct{ Tx []string }
	n.must(t, "getblock", &block, blocks[0], 1)
	if len(block.Tx) != 1 {
		t.Fatal("expected one coinbase")
	}
	id, err := hex.DecodeString(block.Tx[0])
	if err != nil || len(id) != 32 {
		t.Fatal("bad funding txid")
	}
	var coin struct{ ScriptPubKey struct{ Hex string } }
	n.must(t, "gettxout", &coin, block.Tx[0], 0, false)
	if coin.ScriptPubKey.Hex != hex.EncodeToString(spk) {
		t.Fatal("unexpected locking script")
	}
	slices.Reverse(id)
	f := restore()
	f.outpoint = [32]byte(id)
	return f, blocks[0]
}

func hash256(b []byte) [32]byte {
	h := sha256.Sum256(b)
	return sha256.Sum256(h[:])
}

// The test profile has one input and one output. Both scripts are below 64 KiB.
func (f dualFixture) wire(script []byte) []byte {
	le := binary.LittleEndian
	b := le.AppendUint32(nil, 2)
	b = append(b, 1)
	b = append(b, f.outpoint[:]...)
	b = le.AppendUint32(b, 0)
	if len(script) < 253 {
		b = append(b, byte(len(script)))
	} else {
		b = le.AppendUint16(append(b, 253), uint16(len(script)))
	}
	b = append(b, script...)
	b = le.AppendUint32(b, 0xffffffff)
	b = append(b, 1)
	b = le.AppendUint64(b, uint64(f.outputValue))
	b = append(b, byte(len(f.destination)))
	b = append(b, f.destination...)
	return le.AppendUint32(b, 0)
}

func (f dualFixture) spend(t *testing.T, ec *secp256k1.PrivateKey, context string, amount int64) []byte {
	t.Helper()
	le := binary.LittleEndian
	legacy := hash256(le.AppendUint32(f.wire(f.program), 1))
	classical := append(ecdsa.Sign(ec, legacy[:]).Serialize(), 1)
	pre := append([]byte("dogecoin-pq:dual-spend:v1\x00"), legacy[:]...)
	pre = le.AppendUint64(pre, uint64(amount))
	pre = append(pre, byte(len(classical)))
	digest := sha256.Sum256(append(pre, classical...))
	sig, err := pqc.Sign(f.pq.Algorithm, f.pq.PrivateKey, digest[:], []byte(context))
	if err != nil {
		t.Fatal(err)
	}
	script := append([]byte{byte(len(classical))}, classical...)
	script = append(script, 33)
	script = append(script, f.ec.PubKey().SerializeCompressed()...)
	for _, run := range [][]byte{sig, f.pq.PublicKey} {
		for len(run) > 0 {
			size := min(len(run), 520)
			script = le.AppendUint16(append(script, 0x4d), uint16(size))
			script = append(script, run[:size]...)
			run = run[size:]
		}
	}
	return f.wire(script)
}

func mineBlocks(t *testing.T, n *node, count, aux int) []string {
	t.Helper()
	var hashes []string
	n.must(t, "generatetoaddress", &hashes, count, blockRewardDestination, 1000000, aux)
	if len(hashes) != count {
		t.Fatal("wrong number of generated blocks")
	}
	return hashes
}

func awaitNode(t *testing.T, label string, ok func() bool) {
	t.Helper()
	deadline := time.Now().Add(60 * time.Second)
	for time.Now().Before(deadline) {
		if ok() {
			return
		}
		time.Sleep(100 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for %s", label)
}

func awaitTip(t *testing.T, n *node, hash string) {
	t.Helper()
	awaitNode(t, "P2P tip", func() bool {
		var tip string
		n.must(t, "getbestblockhash", &tip)
		return tip == hash
	})
}

func inPool(t *testing.T, n *node, id string) bool {
	t.Helper()
	var ids []string
	n.must(t, "getrawmempool", &ids)
	return slices.Contains(ids, id)
}

func rejectSpend(t *testing.T, n *node, raw []byte, reason string) {
	t.Helper()
	err := n.call("sendrawtransaction", nil, hex.EncodeToString(raw))
	if e, ok := err.(*rpcError); !ok || e.Code != -26 || !strings.Contains(e.Message, reason) {
		t.Fatalf("expected mempool rejection %s, got %v", reason, err)
	}
}

// A disconnected stock miner is a differential control. The same synthetic
// transaction must fail when checked by the upgraded node in a full block.
func checkRejectedBlock(t *testing.T, upgraded *node, history []string, bad []byte) {
	t.Helper()
	control := startCore(t)
	transfer(t, upgraded, control, history)
	var id string
	control.must(t, "sendrawtransaction", &id, hex.EncodeToString(bad))
	hash := mineBlocks(t, control, 1, 1)[0]
	var block struct{ Tx []string }
	control.must(t, "getblock", &block, hash, 1)
	if !slices.Contains(block.Tx, id) {
		t.Fatal("control did not include the test transaction")
	}
	var raw, reason string
	control.must(t, "getblock", &raw, hash, 0)
	upgraded.must(t, "submitblock", &reason, raw)
	if reason != "bad-pq-signature" {
		t.Fatalf("unexpected block validation result: %q", reason)
	}
	awaitTip(t, upgraded, history[len(history)-1])
	t.Log("stock control included a wrong-context fixture; upgraded ConnectBlock rejected it with bad-pq-signature")
}

func TestDualAdmissionAndRelay(t *testing.T) {
	bin := os.Getenv("DOGECOIND_PQ")
	if bin == "" {
		t.Skip("set DOGECOIND_PQ and DOGECOIND for dual-rule Regtest")
	}
	if os.Getenv("DOGECOIND") == "" {
		t.Fatal("stock daemon required")
	}
	opts := options{pq: true, dual: true, listen: true}
	a := startNode(t, bin, opts)
	expectCode(t, a, "generatedualfixture", "00", -8)
	f, first := fundDual(t, a)
	expectCode(t, a, "generatedualfixture", strings.Repeat("00", 52), -8)
	const ctx = "dogecoin-pq:dual:regtest:v1"
	valid := f.spend(t, f.ec, ctx, fixtureAmount)
	wrongCtx := f.spend(t, f.ec, "dogecoin-pq:tx:v3:regtest", fixtureAmount)
	rejectSpend(t, a, valid, "premature-spend-of-coinbase")
	history := append([]string{first}, mineBlocks(t, a, 18, 0)...)
	history = append(history, mineBlocks(t, a, 41, 1)...)
	tip := history[59]
	rejectSpend(t, a, wrongCtx, "bad-pq-signature")
	rejectSpend(t, a, f.spend(t, f.ec, ctx, fixtureAmount-1), "bad-pq-signature")
	damaged := bytes.Clone(valid)
	key := bytes.Index(damaged, f.pq.PublicKey[:520])
	if key < 0 {
		t.Fatal("missing first key push")
	}
	damaged[key] ^= 1
	rejectSpend(t, a, damaged, "bad-pq-commitment")
	rejectSpend(t, a, f.wire(nil), "bad-pq-framing")
	version := bytes.Clone(valid)
	version[0] = 1
	rejectSpend(t, a, version, "bad-pq-shape")
	// An extra byte inside scriptSig cannot be ignored. This profile always
	// uses a three-byte CompactSize for the input script.
	size := int(binary.LittleEndian.Uint16(valid[42:44]))
	extra := append(bytes.Clone(valid[:44+size]), 0)
	extra = append(extra, valid[44+size:]...)
	binary.LittleEndian.PutUint16(extra[42:44], uint16(size+1))
	rejectSpend(t, a, extra, "bad-pq-framing")
	modified := bytes.Clone(valid)
	// Skip the two direct pushes and the first OP_PUSHDATA2 header.
	modified[44+1+int(valid[44])+1+33+3] ^= 1
	rejectSpend(t, a, modified, "bad-pq-signature")
	// A valid PQ proof over an incorrect ECDSA signature must still fail Script.
	other, err := secp256k1.GeneratePrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	defer other.Zero()
	rejectSpend(t, a, f.spend(t, other, ctx, fixtureAmount), "script-verify-flag")
	t.Run("block-negative", func(t *testing.T) { checkRejectedBlock(t, a, history, wrongCtx) })
	if t.Failed() {
		return
	}

	// A fourth, disconnected node separates relay policy from block validity.
	strict := startNode(t, bin, options{pq: true, dual: true, standard: true})
	transfer(t, a, strict, history)
	rejectSpend(t, strict, valid, "scriptsig-size")

	// A -- stock -- B. No RPC submission of transactions or blocks to either
	// receiving node. All positive transfers below require loopback P2P.
	stock := startNode(t, os.Getenv("DOGECOIND"), options{listen: true})
	b := startNode(t, bin, opts)
	stock.must(t, "addnode", nil, a.peer, "onetry")
	awaitTip(t, stock, tip)
	b.must(t, "addnode", nil, stock.peer, "onetry")
	awaitTip(t, b, tip)
	var peers []struct {
		Addr    string
		Version int
	}
	stock.must(t, "getpeerinfo", &peers)
	if len(peers) != 2 {
		t.Fatalf("expected two stock peers, got %d", len(peers))
	}
	for _, peer := range peers {
		if !strings.HasPrefix(peer.Addr, "127.0.0.1:") || peer.Version == 0 {
			t.Fatal("expected negotiated loopback peer")
		}
	}
	var txid string
	a.must(t, "sendrawtransaction", &txid, hex.EncodeToString(valid))
	local := hash256(valid)
	slices.Reverse(local[:])
	if txid != hex.EncodeToString(local[:]) || !inPool(t, a, txid) {
		t.Fatal("unexpected admission result")
	}
	awaitNode(t, "stock and upgraded mempools", func() bool { return inPool(t, stock, txid) && inPool(t, b, txid) })
	t.Log("A -> stock -> B transaction relay and three matching mempools verified")
	mined := mineBlocks(t, b, 1, 1)[0]
	awaitTip(t, stock, mined)
	awaitTip(t, a, mined)
	for _, n := range []*node{a, stock, b} {
		var block struct{ Tx []string }
		n.must(t, "getblock", &block, mined, 1)
		if !slices.Contains(block.Tx, txid) || inPool(t, n, txid) {
			t.Fatal("missing confirmation or stale mempool")
		}
		var coin struct {
			Confirmations int
			ScriptPubKey  struct{ Hex string }
		}
		n.must(t, "gettxout", &coin, txid, 0, false)
		if coin.Confirmations != 1 || coin.ScriptPubKey.Hex != hex.EncodeToString(f.destination) {
			t.Fatal("confirmed UTXO mismatch")
		}
	}
	t.Log("B -> stock -> A AuxPoW block relay, confirmation and UTXO parity verified")
	transfer(t, b, strict, []string{mined})
	t.Log("standard policy rejected the scriptSig but validated the mined block")
	a.must(t, "invalidateblock", nil, mined)
	awaitTip(t, a, tip)
	if !inPool(t, a, txid) {
		t.Fatal("disconnected transaction missing from mempool")
	}
	a.must(t, "reconsiderblock", nil, mined)
	awaitTip(t, a, mined)
	if inPool(t, a, txid) {
		t.Fatal("reconnected transaction still in mempool")
	}
	t.Log("disconnect restored the transaction and reconsideration removed it")
}
