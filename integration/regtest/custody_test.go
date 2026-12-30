package regtest

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"os"
	"path/filepath"
	"testing"

	"github.com/decred/dcrd/dcrec/secp256k1/v4"
	"github.com/decred/dcrd/dcrec/secp256k1/v4/ecdsa"
	"github.com/dogecoinpq/dogecoin-pq/pkg/address"
	"github.com/dogecoinpq/dogecoin-pq/pkg/audit"
	"github.com/dogecoinpq/dogecoin-pq/pkg/pqc"
)

// Check both signatures and the entire transaction independently of Core.
// Only public wire data crosses the RPC boundary.
func checkCustodySpend(t *testing.T, raw string, f dualFixture, amount int64) {
	t.Helper()
	le := binary.LittleEndian
	tx, err := hex.DecodeString(raw)
	if err != nil || len(tx) < 44 || tx[41] != 253 {
		t.Fatal("invalid signed transaction framing")
	}
	size := int(le.Uint16(tx[42:44]))
	if size > len(tx)-44 || !bytes.Equal(tx, f.wire(tx[44:44+size])) {
		t.Fatal("signed transaction differs from reviewed transfer")
	}
	legacy := hash256(le.AppendUint32(f.wire(f.program), 1))
	verifyDualInput(t, tx[44:44+size], f.program, amount, legacy)
}

func verifyDualInput(t *testing.T, proof, program []byte, amount int64, legacy [32]byte) {
	t.Helper()
	le := binary.LittleEndian
	script := bytes.NewReader(proof)
	read := func(n int) []byte {
		b := make([]byte, n)
		if k, err := script.Read(b); err != nil || k != n {
			t.Fatal("truncated proof")
		}
		return b
	}
	chunks := func(n int) []byte {
		var b []byte
		for len(b) < n {
			k := min(520, n-len(b))
			if read(1)[0] != 0x4d || int(le.Uint16(read(2))) != k {
				t.Fatal("noncanonical chunk")
			}
			b = append(b, read(k)...)
		}
		return b
	}
	ec := read(int(read(1)[0]))
	if len(ec) < 9 || len(ec) > 73 || ec[len(ec)-1] != 1 || read(1)[0] != 33 {
		t.Fatal("unexpected classical framing")
	}
	pk := read(33)
	sig, pub := chunks(2420), chunks(1312)
	key, err := secp256k1.ParsePubKey(pk)
	if err != nil {
		t.Fatal(err)
	}
	der, err := ecdsa.ParseDERSignature(ec[:len(ec)-1])
	ecID := audit.Hash160(pk)
	if err != nil || !bytes.Equal(der.Serialize(), ec[:len(ec)-1]) || !der.Verify(legacy[:], key) || !bytes.Equal(ecID[:], program[46:66]) {
		t.Fatal("classical proof mismatch")
	}
	commitment, err := address.PubKeyHash(pqc.AlgMLDSA44, pub)
	if err != nil || script.Len() != 0 || !bytes.Equal(commitment[:], program[6:38]) {
		t.Fatal("ML-DSA key mismatch")
	}
	pre := append([]byte("dogecoin-pq:dual-spend:v1\x00"), legacy[:]...)
	pre = le.AppendUint64(pre, uint64(amount))
	digest := sha256.Sum256(append(append(pre, byte(len(ec))), ec...))
	valid, err := pqc.Verify(pqc.AlgMLDSA44, pub, digest[:], sig, []byte("dogecoin-pq:dual:regtest:v1"))
	if err != nil || !valid {
		t.Fatal("independent ML-DSA verification failed")
	}
}

// Use only a second copy of our own synthetic test backup. Change the tags
// without touching the BDB layout or the original copy used for recovery.
func checkDamagedSlots(t *testing.T, bin string, wallet *node, pass string, hdRoot bool) {
	t.Helper()
	snapshot, err := os.ReadFile(filepath.Join(wallet.backupDir, backupName))
	if err != nil {
		t.Fatal(err)
	}
	defer clear(snapshot)
	marker := []byte("DPQ-SLOT-v1\x00")
	size, minimum := 92, 2
	if hdRoot {
		size, minimum = 60, 1
	}
	damaged := 0
	for rest := snapshot; ; {
		i := bytes.Index(rest, marker)
		if i < 0 {
			break
		}
		end := i + len(marker) + size
		if end > len(rest) {
			t.Fatal("incomplete test record")
		}
		rest[end-1] ^= 1
		rest = rest[end:]
		damaged++
	}
	if damaged < minimum {
		t.Fatal("missing test records")
	}
	copyNode := &node{backupDir: t.TempDir(), stopped: true}
	if err := os.WriteFile(filepath.Join(copyNode.backupDir, backupName), snapshot, 0600); err != nil {
		t.Fatal(err)
	}
	bad := startNode(t, bin, options{wallet: true, pq: true, dual: true, custody: true, hdPayments: hdRoot, restore: copyNode})
	bad.must(t, "walletpassphrase", nil, pass, 120)
	if hdRoot {
		expectWalletError(t, bad, -4, "getdualrecipient", []int{0, 0, 0})
		expectWalletError(t, bad, -4, "getdualbalance", []int{0, 0, 0}, 1)
		expectWalletError(t, bad, -4, "initdualhd")
		return
	}
	for _, i := range []int{0, 255} {
		expectWalletError(t, bad, -4, "getdualkeyscript", i)
		expectWalletError(t, bad, -4, "createdualkey", i)
	}
}

func TestNativeCustody(t *testing.T) {
	bin := os.Getenv("DOGECOIND_NATIVE_WALLET")
	if bin == "" {
		t.Skip("requires the wallet-enabled Regtest overlay")
	}
	const create, lookup, sign = "createdualkey", "getdualkeyscript", "signdualtransfer"
	off := startNode(t, bin, options{wallet: true, pq: true, dual: true, nativePreview: true})
	for _, method := range []string{create, lookup, sign} {
		expectWalletError(t, off, -32601, method)
	}
	opts := options{wallet: true, pq: true, dual: true, custody: true, nativePreview: true}
	empty := startNode(t, bin, opts)
	expectWalletError(t, empty, -15, create, 0)
	pass := rand.Text()
	encryptedBackup(t, empty, pass)
	opts.restore = empty
	n := startNode(t, bin, opts)
	expectWalletError(t, n, -13, create, 0)
	n.must(t, "walletpassphrase", nil, pass, 120)
	for _, bad := range []any{-1, 256, 1.25, "0"} {
		expectWalletError(t, n, -8, create, bad)
	}
	var source, change, receive, next string
	n.must(t, "getnewaddress", &source)
	n.must(t, "getrawchangeaddress", &change)
	n.must(t, create, &receive, 0)
	n.must(t, create, &next, 255)
	if receive == next || len(receive) != 136 || len(next) != 136 {
		t.Fatal("invalid or reused script")
	}
	program, err := hex.DecodeString(receive)
	if err != nil {
		t.Fatal(err)
	}
	target, err := hex.DecodeString(next)
	if err != nil {
		t.Fatal(err)
	}
	expectWalletError(t, n, -4, create, 0)
	expectWalletError(t, n, -4, lookup, 1)
	n.must(t, "walletlock", nil)
	expectWalletError(t, n, -13, lookup, 0)
	newPass := rand.Text()
	n.must(t, "walletpassphrasechange", nil, pass, newPass)
	n.must(t, "backupwallet", nil, backupName)
	checkDamagedSlots(t, bin, n, newPass, false)
	n.must(t, "walletpassphrase", nil, newPass, 120)
	// Slot 1 is deliberately absent from the pre-funding snapshot.
	n.must(t, create, nil, 1)
	var history []string
	n.must(t, "generatetoaddress", &history, 1, source, 1000000, 0)
	var block struct{ Tx []string }
	n.must(t, "getblock", &block, history[0], 1)
	funding := block.Tx[0]
	history = append(history, mineBlocks(t, n, 18, 0)...)
	history = append(history, mineBlocks(t, n, 42, 1)...)
	var plan struct {
		Unsigned string `json:"unsigned_hex"`
	}
	n.must(t, "previewdualmigration", &plan, funding, 0, receive, change, 10*testCoin, testCoin)
	if plan.Unsigned != migrationTemplate(wireID(t, funding), program, ownedScript(t, n, change)) {
		t.Fatal("unexpected migration")
	}
	var id string
	n.must(t, "sendrawtransaction", &id, signLegacy(t, n, plan.Unsigned))
	n.must(t, "walletlock", nil)
	history = append(history, mineBlocks(t, n, 1, 1)...)
	opts.restore = n
	opts.savedBackup = true
	restored := startNode(t, bin, opts)
	transfer(t, n, restored, history)
	checkCoin(t, restored, id, 0, program, migrated/testCoin)
	checkCoin(t, restored, id, 1, ownedScript(t, restored, change), 10)
	args := []any{id, 0, 0, 255, next, migrated, testCoin}
	expectWalletError(t, restored, -13, sign, args...)
	expectWalletError(t, restored, -14, "walletpassphrase", pass, 60)
	expectWalletError(t, restored, -13, lookup, 255)
	restored.must(t, "walletpassphrase", nil, newPass, 120)
	expectWalletError(t, restored, -4, lookup, 1)
	for index, want := range map[int]string{0: receive, 255: next} {
		var got string
		restored.must(t, lookup, &got, index)
		if got != want {
			t.Fatal("restored script changed")
		}
	}
	for _, bad := range []struct {
		i int
		v any
	}{{0, funding}, {1, 1}, {2, 255}, {3, 0}, {4, receive}, {5, migrated - 1}, {6, -1}, {6, 1000 * testCoin}} {
		altered := append([]any(nil), args...)
		altered[bad.i] = bad.v
		expectWalletError(t, restored, -8, sign, altered...)
	}
	coins := []map[string]any{{"txid": id, "vout": 0}}
	restored.must(t, "lockunspent", nil, false, coins)
	expectWalletError(t, restored, -8, sign, args...)
	restored.must(t, "lockunspent", nil, true, coins)
	restored.must(t, "walletlock", nil)
	restored.must(t, "walletpassphrase", nil, newPass, 1)
	awaitNode(t, "custody unlock expiry", func() bool {
		err := restored.call(lookup, nil, 0)
		e, ok := err.(*rpcError)
		return ok && e.Code == -13
	})
	expectWalletError(t, restored, -13, sign, args...)
	restored.must(t, "walletpassphrase", nil, newPass, 120)
	var signed string
	restored.must(t, sign, &signed, args...)
	checkCustodySpend(t, signed, dualFixture{program: program, outpoint: wireID(t, id), destination: target, outputValue: migrated - testCoin}, migrated)
	var pool []string
	restored.must(t, "getrawmempool", &pool)
	if len(pool) != 0 {
		t.Fatal("signing relayed transaction")
	}
	restored.must(t, "walletlock", nil)
	expectWalletError(t, restored, -13, sign, args...)
	var child string
	restored.must(t, "sendrawtransaction", &child, signed)
	restored.must(t, "walletpassphrase", nil, newPass, 120)
	expectWalletError(t, restored, -8, sign, args...)
	mined := mineBlocks(t, restored, 1, 1)
	expectWalletError(t, restored, -8, sign, args...)
	transfer(t, restored, n, mined)
	for _, node := range []*node{n, restored} {
		checkCoin(t, node, id, 0, nil, 0)
		checkCoin(t, node, child, 0, target, migrated/testCoin-1)
	}
	t.Log("pre-funding encrypted wallet backup restored after passphrase change; independent Go verification and both Core tips confirmed the native dual spend")
}
