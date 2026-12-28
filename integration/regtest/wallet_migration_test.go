package regtest

import (
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"slices"
	"testing"
)

func wireID(t *testing.T, id string) [32]byte {
	t.Helper()
	raw, err := hex.DecodeString(id)
	if err != nil || len(raw) != 32 {
		t.Fatal("invalid transaction id")
	}
	slices.Reverse(raw)
	return [32]byte(raw)
}

func ownedScript(t *testing.T, n *node, addr string) []byte {
	t.Helper()
	var info struct {
		IsMine       bool
		ScriptPubKey string
	}
	n.must(t, "validateaddress", &info, addr)
	spk, err := hex.DecodeString(info.ScriptPubKey)
	if !info.IsMine || err != nil || len(spk) != 25 {
		t.Fatal("expected restored wallet to own a P2PKH address")
	}
	return spk
}

const testCoin = 100000000
const migrated = fixtureAmount - 11*testCoin

// A new client constructs the exact destination and a separate legacy change
// output. The unmodified wallet signs the ordinary P2PKH input over both.
func migrationTemplate(id [32]byte, dest, change []byte) string {
	le := binary.LittleEndian
	b := le.AppendUint32(nil, 2)
	b = append(b, 1)
	b = append(b, id[:]...)
	b = le.AppendUint32(b, 0)
	b = append(b, 0)
	b = le.AppendUint32(b, 0xffffffff)
	b = append(b, 2)
	b = le.AppendUint64(b, uint64(migrated))
	b = append(b, byte(len(dest)))
	b = append(b, dest...)
	b = le.AppendUint64(b, 10*testCoin)
	b = append(b, byte(len(change)))
	b = append(b, change...)
	return hex.EncodeToString(le.AppendUint32(b, 0))
}

func signLegacy(t *testing.T, wallet *node, unsigned string) string {
	t.Helper()
	var result struct {
		Complete bool
		Hex      string
	}
	wallet.must(t, "signrawtransaction", &result, unsigned)
	if !result.Complete || result.Hex == "" {
		t.Fatal("legacy wallet could not sign the input")
	}
	return result.Hex
}

func checkCoin(t *testing.T, n *node, id string, index int, program []byte, coins int64) {
	t.Helper()
	// All fixtures here pay whole coins. Core emits a fixed decimal scale.
	var out *struct {
		Value        json.Number
		ScriptPubKey struct{ Hex string }
	}
	n.must(t, "gettxout", &out, id, index, false)
	if program == nil {
		if out != nil {
			t.Fatal("expected spent output")
		}
		return
	}
	if out == nil || out.ScriptPubKey.Hex != hex.EncodeToString(program) || out.Value.String() != fmt.Sprintf("%d.00000000", coins) {
		t.Fatal("unexpected confirmed script or value")
	}
}

// The stock wallet creates only disposable Regtest keys. The Go harness
// receives addresses and signed transactions, never exported private keys.
func TestRestoredLegacyMigration(t *testing.T) {
	bin := os.Getenv("DOGECOIND_WALLET")
	if bin == "" {
		t.Skip("set DOGECOIND_WALLET to a wallet-enabled stock Regtest daemon")
	}
	original := startNode(t, bin, options{wallet: true})
	var source, change string
	original.must(t, "getnewaddress", &source)
	original.must(t, "getrawchangeaddress", &change)
	if source == change {
		t.Fatal("change must use a fresh address")
	}
	var first []string
	original.must(t, "generatetoaddress", &first, 1, source, 1000000, 0)
	if len(first) != 1 {
		t.Fatal("expected one funding block")
	}
	var block struct{ Tx []string }
	original.must(t, "getblock", &block, first[0], 1)
	if len(block.Tx) != 1 {
		t.Fatal("expected coinbase only")
	}
	funding := block.Tx[0]
	history := append(first, mineBlocks(t, original, 18, 0)...)
	history = append(history, mineBlocks(t, original, 42, 1)...)
	wallet := startNode(t, bin, options{wallet: true, restore: original})
	sourceScript := ownedScript(t, wallet, source)
	changeScript := ownedScript(t, wallet, change)
	up := startNode(t, os.Getenv("DOGECOIND_PQ"), options{pq: true, dual: true})
	transfer(t, original, wallet, history)
	checkCoin(t, wallet, funding, 0, sourceScript, fixtureAmount/testCoin)
	transfer(t, wallet, up, history)
	checkCoin(t, up, funding, 0, sourceScript, fixtureAmount/testCoin)

	f := newDual(t)
	unsigned := migrationTemplate(wireID(t, funding), f.program, changeScript)
	signed := signLegacy(t, wallet, unsigned)
	var id string
	wallet.must(t, "sendrawtransaction", &id, signed)
	mined := mineBlocks(t, wallet, 1, 1)
	transfer(t, wallet, up, mined)
	for _, n := range []*node{wallet, up} {
		checkCoin(t, n, funding, 0, nil, 0)
		checkCoin(t, n, id, 0, f.program, migrated/testCoin)
		checkCoin(t, n, id, 1, changeScript, 10)
	}
	up.must(t, "invalidateblock", nil, mined[0])
	checkCoin(t, up, funding, 0, sourceScript, fixtureAmount/testCoin)
	checkCoin(t, up, id, 0, nil, 0)
	checkCoin(t, up, id, 1, nil, 0)
	up.must(t, "reconsiderblock", nil, mined[0])
	awaitTip(t, up, mined[0])
	t.Log("restored stock wallet signed the migration; rollback restored the legacy UTXO")

	// Spend each side independently. Rotate the dual destination and return
	// legacy change to a new address in the restored wallet.
	f.outpoint = wireID(t, id)
	f.destination = newDual(t).program
	f.outputValue = migrated - testCoin
	var dualID, legacyID, next, raw string
	wallet.must(t, "getnewaddress", &next)
	nextScript := ownedScript(t, wallet, next)
	wallet.must(t, "createrawtransaction", &raw, []map[string]any{{"txid": id, "vout": 1}}, map[string]int{next: 9})
	up.must(t, "sendrawtransaction", &legacyID, signLegacy(t, wallet, raw))
	proof := f.spend(t, f.ec, "dogecoin-pq:dual:regtest:v1", migrated)
	up.must(t, "sendrawtransaction", &dualID, hex.EncodeToString(proof))
	transfer(t, up, wallet, mineBlocks(t, up, 1, 1))
	for _, n := range []*node{wallet, up} {
		checkCoin(t, n, id, 0, nil, 0)
		checkCoin(t, n, id, 1, nil, 0)
		checkCoin(t, n, legacyID, 0, nextScript, 9)
		checkCoin(t, n, dualID, 0, f.destination, f.outputValue/testCoin)
	}
	t.Log("both nodes confirmed a new dual spend and an independent restored-wallet change spend")
}
