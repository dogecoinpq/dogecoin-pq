//go:build dip360regtest

// Dedicated, bounded Regtest entry point in the pinned DogeGo node package.
// No fallback to a public chain or the stock witness-rejecting mempool.
package node

import (
	"bytes"
	"crypto/subtle"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"math/big"
	"slices"
	"time"

	"dogego/consensus"
	"dogego/mempool"
	"dogego/pow"
	"dogego/store"
	"dogego/wire"
)

const (
	regBits      = 0x207fffff
	regMaxHeight = 96 // below the first Regtest subsidy halving
	regMaxBlock  = 256 << 10
)

var regMagic = [4]byte{0xfa, 0xbf, 0xb5, 0xda}

type regChain struct {
	ids    [][32]byte          // genesis first
	blocks []*wire.ParsedBlock // genesis excluded
	work   *big.Int
	coins  *store.UtxoCache
	pool   *mempool.Pool
}

func newRegChain() *regChain {
	b, _ := hex.DecodeString("3d2160a3b5dc4a9d62e7e66a295f70313ac808440ef7400d6c0772171ce973a5")
	slices.Reverse(b)
	proof, _ := pow.BlockProofFromBits(regBits)
	return &regChain{ids: [][32]byte{[32]byte(b)}, work: proof, coins: store.NewUtxoCache(), pool: mempool.New(32)}
}

// Core's generate RPC uses CAuxPow::initAuxPow with empty branches and
// a minimal parent header. Restrict the experiment to that exact shape.
func regProof(b *wire.ParsedBlock, height int) error {
	h := b.Header.EncodeWire80()
	v := uint32(b.Header.Version)
	if (v != 1 && v != 2 && v>>16 != 98) || (v&256 != 0) != (b.Aux != nil) || b.Header.Bits != regBits || (height >= 20) != (b.Aux != nil) {
		return errors.New("unexpected target or AuxPoW activation")
	}
	if b.Aux == nil {
		return pow.CheckScryptPoW(h[:], regBits)
	}
	a := b.Aux
	if len(a.MerkleBranch) != 0 || len(a.ChainBranch) != 0 || a.MerkleIndex != 0 || a.ChainIndex != 0 ||
		a.Coinbase == nil || !consensus.IsCoinbaseTx(a.Coinbase) || a.Coinbase.HasWitness() || len(a.Coinbase.Vout) != 0 || a.HashBlock != ([32]byte{}) {
		return errors.New("unsupported AuxPoW")
	}
	child := pow.BlockHashLE(h[:])
	slices.Reverse(child[:])
	script := append([]byte{40}, child[:]...)
	script = binary.LittleEndian.AppendUint64(script, 1)
	var parent [80]byte
	parent[0] = 1
	root := a.Coinbase.TxHash()
	copy(parent[36:68], root[:])
	copy(parent[76:], a.ParentHeader80[76:])
	if parent != a.ParentHeader80 || !bytes.Equal(script, a.Coinbase.Vin[0].Script) {
		return errors.New("invalid AuxPoW commitment")
	}
	return pow.CheckScryptPoW(parent[:], regBits)
}

func regCommitment(txs []*wire.Tx) error {
	if len(txs) == 0 || !consensus.IsCoinbaseTx(txs[0]) {
		return errors.New("missing coinbase")
	}
	var commitment []byte
	for _, o := range txs[0].Vout {
		if len(o.PkScript) >= 38 && bytes.HasPrefix(o.PkScript, []byte{0x6a, 0x24, 0xaa, 0x21, 0xa9, 0xed}) {
			commitment = o.PkScript[6:38]
		}
	}
	leaves := make([][32]byte, len(txs))
	for i, tx := range txs {
		if commitment == nil && tx.HasWitness() {
			return errors.New("uncommitted witness")
		}
		if i > 0 {
			leaves[i] = tx.WTxHash()
		}
	}
	if commitment == nil {
		return nil
	}
	nonce := txs[0].Vin[0].Witness
	if len(nonce) != 1 || len(nonce[0]) != 32 {
		return errors.New("nonce")
	}
	root := wire.MerkleRootFromTxHashes(leaves)
	sum := wire.HashPair(root, [32]byte(nonce[0]))
	if subtle.ConstantTimeCompare(sum[:], commitment) != 1 {
		return errors.New("witness root")
	}
	return nil
}

func regPoint(in wire.TxIn) [36]byte {
	var k [36]byte
	copy(k[:], in.PrevHash[:])
	binary.LittleEndian.PutUint32(k[32:], in.PrevIdx)
	return k
}

// Resolve only from our own confirmed chain. No in-block or pool parents.
// Legacy inputs are restricted to the P2PKH funding path.
func (c *regChain) spend(tx *wire.Tx) (int64, int, error) {
	if tx == nil || consensus.IsCoinbaseTx(tx) || tx.LockTime != 0 || len(tx.Vin) > 8 {
		return 0, 0, errors.New("unsupported spend")
	}
	// VerifyScript also calls CheckTransaction. Reject malformed legacy
	// values, shapes and duplicate inputs here, before any coin lookup.
	if !tx.HasWitness() {
		if err := consensus.CheckTransaction(tx, true); err != nil {
			return 0, 0, err
		}
	}
	prev := make(map[[36]byte]wire.TxOut)
	var fee int64
	for _, in := range tx.Vin {
		e, ok := c.coins.LookupOutpoint(in.PrevHash, in.PrevIdx)
		if !ok || e.Coinbase && int64(len(c.ids))-e.Height < 60 || in.Sequence != 0xffffffff {
			return 0, 0, errors.New("missing, immature or nonfinal input")
		}
		s := e.PkScript
		if !tx.HasWitness() && (len(s) != 25 || !bytes.Equal(s[:3], []byte{0x76, 0xa9, 20}) || !bytes.Equal(s[23:], []byte{0x88, 0xac})) {
			return 0, 0, errors.New("unsupported legacy prevout")
		}
		prev[regPoint(in)] = wire.TxOut{Value: e.Value, PkScript: s}
		fee += e.Value
	}
	if tx.HasWitness() {
		v, err := consensus.CheckDIP360Regtest(regMagic, tx, prev)
		return v.Fee, v.Units, err
	}
	view := consensus.UtxoPrevOutView{Source: c.coins}
	if err := consensus.VerifyScript(tx, view); err != nil {
		return 0, 0, err
	}
	if err := consensus.CheckTxInputs(tx, view); err != nil {
		return 0, 0, err
	}
	for _, o := range tx.Vout {
		fee -= o.Value
	}
	return fee, 0, nil
}

// Charge the whole witness budget before any signature verification.
// The transaction verifier separately checks all sizes and commitments.
func regUnits(txs []*wire.Tx) (int, error) {
	total := 0
	for _, tx := range txs {
		if !tx.HasWitness() {
			continue
		}
		for _, in := range tx.Vin {
			w := in.Witness
			if len(w) != 3 || len(w[2]) != 1 {
				return 0, errors.New("witness layout")
			}
			switch w[2][0] {
			case 1:
				total += 3
			case 2:
				total += 5
			default:
				return 0, errors.New("unsupported scheme")
			}
			if total > 28 {
				return 0, errors.New("block budget")
			}
		}
	}
	return total, nil
}

// Only called on a fresh staging chain. A failure never mutates active state.
func (c *regChain) connect(b *wire.ParsedBlock) error {
	height := len(c.ids)
	if height > regMaxHeight || b.Header.PrevBlock != c.ids[height-1] || len(b.Txs) < 1 || len(b.Txs) > 32 {
		return errors.New("block shape or linkage")
	}
	var times []uint32
	if height <= 11 {
		times = append(times, 1296688602)
	}
	for _, p := range c.blocks[max(0, height-12):] {
		times = append(times, p.Header.Timestamp)
	}
	slices.Sort(times)
	if b.Header.Timestamp <= times[len(times)/2] || int64(b.Header.Timestamp) > time.Now().Unix()+7200 {
		return errors.New("block time")
	}
	if err := regProof(b, height); err != nil {
		return err
	}
	if err := wire.VerifyBlockMerkle(b); err != nil {
		return err
	}
	if err := regCommitment(b.Txs); err != nil {
		return err
	}
	cb := b.Txs[0]
	base := &wire.Tx{Version: cb.Version, Vin: []wire.TxIn{cb.Vin[0]}, Vout: cb.Vout, LockTime: cb.LockTime}
	base.Vin[0].Witness = nil
	if err := consensus.CheckTransaction(base, true); err != nil {
		return err
	}
	spent := make(map[[36]byte]bool)
	ids := make(map[[32]byte]bool)
	units, err := regUnits(b.Txs[1:])
	if err != nil {
		return err
	}
	var fees int64
	for i, tx := range b.Txs {
		id := tx.TxHash()
		if ids[id] {
			return errors.New("duplicate txid")
		}
		ids[id] = true
		for j := range tx.Vout {
			if _, found := c.coins.LookupOutpoint(id, uint32(j)); found {
				return errors.New("overwritten coin")
			}
		}
		if i == 0 {
			continue
		}
		for _, in := range tx.Vin {
			k := regPoint(in)
			if spent[k] {
				return errors.New("block double spend")
			}
			spent[k] = true
		}
		fee, cost, err := c.spend(tx)
		if err != nil {
			return err
		}
		if fee < 0 || fee > consensus.MaxMoney-fees || cost > units {
			return errors.New("fee or block budget")
		}
		units -= cost
		fees += fee
	}
	if units != 0 {
		return errors.New("unaccounted units")
	}
	reward := int64(500000*consensus.KoinuPerCoin) + fees
	for _, o := range cb.Vout {
		reward -= o.Value
	}
	if reward < 0 {
		return errors.New("coinbase overpayment")
	}
	if err := c.coins.ApplyParsedTxs(b.Txs, int64(height)); err != nil {
		return err
	}
	// DogeGo caches every output. Core prunes provably unspendable ones.
	for _, tx := range b.Txs {
		for i, o := range tx.Vout {
			if len(o.PkScript) > 10000 || len(o.PkScript) > 0 && o.PkScript[0] == 0x6a {
				c.coins.RemoveSpentOutpoint(tx.TxHash(), uint32(i))
			}
		}
	}
	h := b.Header.EncodeWire80()
	c.ids = append(c.ids, pow.BlockHashLE(h[:]))
	c.blocks = append(c.blocks, b)
	proof, err := pow.BlockProofFromBits(b.Header.Bits)
	if err != nil {
		return err
	}
	c.work.Add(c.work, proof)
	return nil
}

func (c *regChain) admit(raw []byte) error {
	if len(raw) == 0 || len(raw) > regMaxBlock {
		return errors.New("size")
	}
	tx, err := wire.DeserializeTx(raw)
	if err != nil {
		return err
	}
	enc, err := tx.Serialize()
	if err != nil || !bytes.Equal(raw, enc) || !tx.HasWitness() {
		return errors.New("noncanonical or stripped")
	}
	if _, _, err := c.spend(tx); err != nil {
		return err
	}
	for _, in := range tx.Vin {
		if c.pool.SpendsOutpoint(mempool.TxIDDisplayHex(in.PrevHash), in.PrevIdx) {
			return errors.New("mempool conflict")
		}
	}
	return c.pool.Add(raw)
}

// Rebuild bounded history into a private UTXO view before switching tips.
// Equal work keeps the current chain. Disconnected spends must qualify again.
func (c *regChain) activate(fork int, branch []*wire.ParsedBlock) (int, error) {
	if fork < 0 || fork > len(c.blocks) || fork+len(branch) > regMaxHeight {
		return 0, errors.New("fork range")
	}
	next := newRegChain()
	for _, b := range append(slices.Clone(c.blocks[:fork]), branch...) {
		if err := next.connect(b); err != nil {
			return 0, fmt.Errorf("connect %d: %w", len(next.ids), err)
		}
	}
	if next.work.Cmp(c.work) <= 0 {
		return 0, nil
	}
	for _, raw := range c.pool.RawBlobs() {
		_ = next.admit(raw)
	}
	for _, b := range c.blocks[fork:] {
		for _, tx := range b.Txs[1:] {
			if raw, err := tx.Serialize(); err == nil {
				_ = next.admit(raw)
			}
		}
	}
	depth := len(c.blocks) - fork
	*c = *next
	return depth, nil
}
