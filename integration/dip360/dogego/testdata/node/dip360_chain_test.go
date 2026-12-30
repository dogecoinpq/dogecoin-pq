//go:build dip360regtest

package node

import (
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"dogego/consensus"
	"dogego/pow"
	"dogego/primitives"
	"dogego/wire"
)

// Mine a short, real pre-AuxPoW branch for state-transition tests.
func regTestBlock(t *testing.T, prev [32]byte, seq byte, amount int64) *wire.ParsedBlock {
	t.Helper()
	cb := &wire.Tx{Version: 1, Vin: []wire.TxIn{{PrevIdx: ^uint32(0), Script: []byte{1, seq}}}, Vout: []wire.TxOut{{Value: amount, PkScript: []byte{0x51}}}}
	b := &wire.ParsedBlock{Txs: []*wire.Tx{cb}, Header: primitives.BlockHeader{PrevBlock: prev, Version: 1, Bits: regBits, Timestamp: 1296688602 + uint32(seq), MerkleRoot: cb.TxHash()}}
	for n := uint32(0); n < 1024; n++ {
		b.Header.Nonce = n
		if regProof(b, 1) == nil {
			return b
		}
	}
	t.Fatal("no Regtest proof")
	return nil
}

func TestDIP360StagedFork(t *testing.T) {
	c := newRegChain()
	genesis := c.ids[0]
	original := regTestBlock(t, genesis, 1, 1)
	if _, err := c.activate(0, []*wire.ParsedBlock{original}); err != nil {
		t.Fatal(err)
	}
	tip, view, pool := c.ids[1], c.coins, c.pool
	before := view.SerializedHashLE(tip)
	side := regTestBlock(t, genesis, 2, 2)
	h := side.Header.EncodeWire80()
	reward := int64(500000 * consensus.KoinuPerCoin)
	over := regTestBlock(t, pow.BlockHashLE(h[:]), 3, reward+1)
	if _, err := c.activate(0, []*wire.ParsedBlock{side, over}); err == nil {
		t.Fatal("accepted overpayment")
	}
	if len(c.ids) != 2 || c.ids[1] != tip || c.coins != view || c.pool != pool || c.coins.SerializedHashLE(tip) != before {
		t.Fatal("partial fork mutation")
	}
	if err := regProof(side, 20); err == nil {
		t.Fatal("missing AuxPoW")
	}
	side.Header.Bits--
	if err := regProof(side, 1); err == nil {
		t.Fatal("unexpected target")
	}
	side.Header.Bits = regBits
	for i := 0; i < 1024 && regProof(side, 1) == nil; i++ {
		side.Header.Nonce++
	}
	if _, err := c.activate(0, []*wire.ParsedBlock{side}); err == nil {
		t.Fatal("invalid scrypt proof")
	}
	spend := &wire.Tx{Vout: []wire.TxOut{{Value: 1}}, Vin: []wire.TxIn{{PrevHash: original.Txs[0].TxHash(), Sequence: ^uint32(0)}}}
	if _, _, err := c.spend(spend); err == nil || err.Error() != "missing, immature or nonfinal input" {
		t.Fatal("immature input", err)
	}
}

func TestDIP360LegacyPreflight(t *testing.T) {
	c := newRegChain()
	in := wire.TxIn{PrevIdx: 1, Sequence: ^uint32(0)}
	one := []wire.TxIn{in}
	out := []wire.TxOut{{Value: 1}}
	for _, tc := range []struct {
		inputs  []wire.TxIn
		outputs []wire.TxOut
		reason  string
	}{
		{nil, out, "bad-txns-vin-empty"},
		{one, nil, "bad-txns-vout-empty"},
		{one, []wire.TxOut{{Value: -1}}, "bad-txns-vout-negative"},
		{one, []wire.TxOut{{Value: consensus.MaxMoney + 1}}, "bad-txns-vout-toolarge"},
		{one, []wire.TxOut{{Value: consensus.MaxMoney}, {Value: 1}}, "bad-txns-txouttotal-toolarge"},
		{[]wire.TxIn{in, in}, out, "bad-txns-inputs-duplicate"},
	} {
		fee, units, err := c.spend(&wire.Tx{Vin: tc.inputs, Vout: tc.outputs})
		if err == nil || err.Error() != tc.reason || fee != 0 || units != 0 {
			t.Fatalf("want %s before lookup, got %v", tc.reason, err)
		}
	}
}

func TestDIP360WitnessTree(t *testing.T) {
	// This tests commitment hashing, not spend eligibility. Vary locktime
	// to give each leaf different bytes without needing any secret material.
	data, err := os.ReadFile(filepath.Join(os.Getenv("DIP360_VECTORS"), "dip360_interop.json"))
	var v struct {
		Raw string `json:"wire_hex"`
	}
	if err != nil || json.Unmarshal(data, &v) != nil {
		t.Fatal("vector")
	}
	raw, err := hex.DecodeString(v.Raw)
	if err != nil {
		t.Fatal(err)
	}
	cb := regTestBlock(t, [32]byte{}, 1, 1).Txs[0]
	cb.Vin[0].Witness = [][]byte{make([]byte, 32)}
	txs := []*wire.Tx{cb}
	for i := 1; i <= 4; i++ {
		tx, err := wire.DeserializeTx(raw)
		if err != nil {
			t.Fatal(err)
		}
		tx.LockTime += uint32(i)
		txs = append(txs, tx)
	}
	if units, err := regUnits(txs[1:4]); err != nil || units != 24 {
		t.Fatal("24 units", err)
	}
	if _, err := regUnits(txs[1:]); err == nil {
		t.Fatal("32 units")
	}
	if regCommitment(txs) == nil {
		t.Fatal("missing commitment")
	}
	a := wire.HashPair([32]byte{}, txs[1].WTxHash())
	b := wire.HashPair(txs[2].WTxHash(), txs[3].WTxHash())
	d := wire.HashPair(txs[4].WTxHash(), txs[4].WTxHash())
	for _, row := range []struct {
		count int
		root  [32]byte
	}{
		{4, wire.HashPair(a, b)},
		{5, wire.HashPair(wire.HashPair(a, b), wire.HashPair(d, d))},
	} {
		sum := wire.HashPair(row.root, [32]byte{})
		valid := wire.TxOut{PkScript: append([]byte{0x6a, 0x24, 0xaa, 0x21, 0xa9, 0xed}, sum[:]...)}
		invalid := wire.TxOut{PkScript: append([]byte(nil), valid.PkScript...)}
		invalid.PkScript[6] ^= 1
		cb.Vout = []wire.TxOut{valid, invalid}
		subset := txs[:row.count]
		if regCommitment(subset) == nil {
			t.Fatal("ignored last commitment")
		}
		cb.Vout = []wire.TxOut{invalid, valid}
		if err := regCommitment(subset); err != nil {
			t.Fatal(err)
		}
		for _, tx := range subset[1:] {
			tx.Vin[0].Witness[0][0] ^= 1
			if regCommitment(subset) == nil {
				t.Fatal("changed witness")
			}
			tx.Vin[0].Witness[0][0] ^= 1
		}
		cb.Vin[0].Witness[0][0] ^= 1
		if regCommitment(subset) == nil {
			t.Fatal("changed reserved value")
		}
		cb.Vin[0].Witness[0][0] ^= 1
	}
}
