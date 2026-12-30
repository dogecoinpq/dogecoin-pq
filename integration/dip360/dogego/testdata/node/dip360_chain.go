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
	"maps"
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
	regBits       = 0x207fffff
	regMaxHeight  = 1001000
	regHistoryMax = 768 << 20
	regMaxBlock   = 256 << 10
)

var errRegInput = errors.New("missing, immature or nonfinal input")

var regMagic = [4]byte{0xfa, 0xbf, 0xb5, 0xda}

type regChain struct {
	spill  *regSpill
	staged *regIndex
	cold   *regDB
	prefix int // unchanged committed block count
	disk   bool
	parent *regChain // read-only while staging
	dirty  map[[36]byte]bool

	known   map[[32]byte]int    // active transaction occurrences, including fully spent parents
	ids     [][32]byte          // genesis first
	sizes   []int               // cumulative canonical bytes, including a zero for genesis
	blocks  []*wire.ParsedBlock // genesis excluded
	work    *big.Int
	coins   *store.UtxoCache
	pool    *mempool.Pool
	pending map[[36]byte]wire.TxOut        // unconfirmed outputs, never in the chain digest
	ordered [][]byte                       // accepted parent before child
	undo    []map[[36]byte]store.UtxoEntry // only coins spent from earlier blocks
}

func newRegChain() *regChain {
	b, _ := hex.DecodeString("3d2160a3b5dc4a9d62e7e66a295f70313ac808440ef7400d6c0772171ce973a5")
	slices.Reverse(b)
	proof, _ := pow.BlockProofFromBits(regBits)
	return &regChain{dirty: make(map[[36]byte]bool), known: make(map[[32]byte]int), sizes: []int{0}, ids: [][32]byte{[32]byte(b)}, work: proof, coins: store.NewUtxoCache(), pool: mempool.New(32), pending: make(map[[36]byte]wire.TxOut)}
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

// Pool admission and block validation use disjoint parent views. Only
// prevalidated earlier DIP-360 transactions may contribute extra outputs.
// Legacy inputs are restricted to the P2PKH funding path.
func (c *regChain) spend(tx *wire.Tx) (int64, int, error) {
	return c.resolve(tx, nil)
}

func (c *regChain) resolve(tx *wire.Tx, parents map[[36]byte]wire.TxOut) (int64, int, error) {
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
		if out, ok := parents[regPoint(in)]; ok && tx.HasWitness() && in.Sequence == 0xffffffff {
			prev[regPoint(in)] = out
			continue
		}
		e, ok := c.lookup(in.PrevHash, in.PrevIdx)
		if !ok || e.Coinbase && int64(len(c.ids))-e.Height < 60 || in.Sequence != 0xffffffff {
			return 0, 0, errRegInput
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
	view := consensus.UtxoPrevOutView{Source: c}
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

// These outputs never have a native coin row. In particular a witness
// commitment must not add a tombstone on either connect or disconnect.
func regUnspendable(o wire.TxOut) bool {
	return len(o.PkScript) > 10000 || len(o.PkScript) > 0 && o.PkScript[0] == 0x6a
}

// Only called on a fresh staging chain. A failure never mutates active state.
func (c *regChain) connect(b *wire.ParsedBlock) error {
	return c.connectWork(checkWork(b, len(c.ids)))
}

func (c *regChain) connectWork(work blockWork) error {
	height := len(c.ids)
	if work.err != nil {
		return work.err
	}
	if work.b == nil || work.height != height {
		return errState
	}
	b := work.b
	if height > regMaxHeight || b.Header.PrevBlock != c.ids[height-1] || len(b.Txs) < 1 || len(b.Txs) > 32 {
		return errors.New("block shape or linkage")
	}
	encoded, err := wire.SerializeBlock(b)
	if err != nil || len(encoded) > regMaxBlock || c.sizes[height-1]+len(encoded) > regHistoryMax {
		return errors.New("block history limit")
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
	parents := make(map[[36]byte]wire.TxOut)
	undo := make(map[[36]byte]store.UtxoEntry)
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
			if _, found := c.lookup(id, uint32(j)); found {
				return errors.New("overwritten coin")
			}
		}
		if c.disk && c.cold.fault != nil {
			return errState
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
			if coin, ok := c.lookup(in.PrevHash, in.PrevIdx); ok {
				undo[k] = coin
			}
		}
		fee, cost, err := c.resolve(tx, parents)
		if err != nil {
			return err
		}
		if fee < 0 || fee > consensus.MaxMoney-fees || cost > units {
			return errors.New("fee or block budget")
		}
		units -= cost
		fees += fee
		regRemember(parents, tx)
	}
	if units != 0 {
		return errors.New("unaccounted units")
	}
	reward := regSubsidy(height) + fees
	for _, o := range cb.Vout {
		reward -= o.Value
	}
	if reward < 0 {
		return errors.New("coinbase overpayment")
	}
	if c.spill != nil {
		for k, e := range undo {
			if !c.spill.change(k, len(e.PkScript), -1) {
				return errState
			}
		}
	}
	for k := range spent {
		c.dirty[k] = true
	}
	if err := c.coins.ApplyParsedTxs(b.Txs, int64(height)); err != nil {
		return err
	}
	// DogeGo caches every output. Core prunes provably unspendable ones.
	for _, tx := range b.Txs {
		id := tx.TxHash()
		for i, o := range tx.Vout {
			if regUnspendable(o) {
				c.coins.RemoveSpentOutpoint(id, uint32(i))
				continue
			}
			k := regPoint(wire.TxIn{PrevHash: id, PrevIdx: uint32(i)})
			if c.spill != nil && !spent[k] && !c.spill.change(k, len(o.PkScript), 1) {
				return errState
			}
			c.dirty[k] = true
		}
	}
	return c.attach(b, len(encoded), undo)
}

// Index an already validated body. Receipt-bound restore rebuilds only
// this metadata, without running historical scripts or applying spends.
func (c *regChain) attach(b *wire.ParsedBlock, size int, undo map[[36]byte]store.UtxoEntry) error {
	height := len(c.ids)
	if height > regMaxHeight || b.Header.PrevBlock != c.ids[height-1] || b.Header.Bits != regBits || len(b.Txs) < 1 || len(b.Txs) > 32 || size > regMaxBlock || c.sizes[height-1]+size > regHistoryMax {
		return errState
	}
	for _, tx := range b.Txs {
		id := tx.TxHash()
		if c.spill != nil {
			c.spill.parents[id[0]] = append(c.spill.parents[id[0]], id)
		} else {
			c.known[id]++
		}
	}
	h := b.Header.EncodeWire80()
	c.ids = append(c.ids, pow.BlockHashLE(h[:]))
	c.sizes = append(c.sizes, c.sizes[height-1]+size)
	c.blocks = append(c.blocks, b)
	c.undo = append(c.undo, undo)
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
	if _, _, err := c.resolve(tx, c.pending); err != nil {
		return err
	}
	for _, in := range tx.Vin {
		if c.pool.SpendsOutpoint(mempool.TxIDDisplayHex(in.PrevHash), in.PrevIdx) {
			return errors.New("mempool conflict")
		}
	}
	if len(c.ordered) >= 32 {
		return errors.New("pool limit")
	}
	if err := c.pool.Add(raw); err != nil {
		return err
	}
	c.ordered = append(c.ordered, bytes.Clone(raw))
	regRemember(c.pending, tx)
	return nil
}

func regSubsidy(height int) int64 {
	if height >= 900 {
		return 10000 * consensus.KoinuPerCoin
	}
	return int64(500000*consensus.KoinuPerCoin) >> (height / 150)
}

func regRemember(outputs map[[36]byte]wire.TxOut, tx *wire.Tx) {
	if !tx.HasWitness() {
		return
	}
	id := tx.TxHash()
	for i, out := range tx.Vout {
		outputs[regPoint(wire.TxIn{PrevHash: id, PrevIdx: uint32(i)})] = out
	}
}

// A branch holds only its writes and tombstones until it wins.
func (c *regChain) lookup(id [32]byte, n uint32) (store.UtxoEntry, bool) {
	k := regPoint(wire.TxIn{PrevHash: id, PrevIdx: n})
	if !c.dirty[k] {
		if c.spill != nil {
			return c.spill.lookup(k)
		}
		if c.parent != nil {
			return c.parent.lookup(id, n)
		}
		if c.disk {
			return c.cold.coin(k)
		}
	}
	return c.coins.LookupOutpoint(id, n)
}
func (c *regChain) UnspentOutpoint(id [32]byte, n uint32) (int64, []byte, bool) {
	e, ok := c.lookup(id, n)
	return e.Value, e.PkScript, ok
}
func (c *regChain) UnspentEntry(id [32]byte, n uint32) (int64, bool, int64, []byte, bool) {
	e, ok := c.lookup(id, n)
	return e.Height, e.Coinbase, e.Value, e.PkScript, ok
}

// Reserve exactly one suffix. Growing four cloned slices on the first
// appended block would briefly retain two copies of the shared prefix.
func withSuffix[T any](prefix []T, extra int) []T {
	out := make([]T, len(prefix), len(prefix)+extra)
	copy(out, prefix)
	return out
}

func (c *regChain) stage(fork, extra int) (*regChain, error) {
	for i := max(0, fork-11); i < len(c.blocks); i++ {
		if err := c.hydrate(i); err != nil {
			return nil, err
		}
	}
	next := newRegChain()
	next.parent = c
	next.disk = c.disk
	next.prefix = min(c.prefix, fork)
	next.cold = c.cold
	next.known = maps.Clone(c.known)
	next.ids = withSuffix(c.ids[:fork+1], extra)
	next.sizes = withSuffix(c.sizes[:fork+1], extra)
	next.blocks = withSuffix(c.blocks[:fork], extra)
	next.undo = withSuffix(c.undo[:fork], extra)
	next.work.Mul(next.work, big.NewInt(int64(fork+1))) // fixed target including genesis
	for i := len(c.blocks) - 1; i >= fork; i-- {
		for _, tx := range c.blocks[i].Txs {
			id := tx.TxHash()
			next.known[id]--
			if next.known[id] == 0 {
				delete(next.known, id)
			}
			for j, o := range tx.Vout {
				if regUnspendable(o) {
					continue
				}
				next.dirty[regPoint(wire.TxIn{PrevHash: id, PrevIdx: uint32(j)})] = true
				next.coins.RemoveSpentOutpoint(id, uint32(j))
			}
		}
		for k, e := range c.undo[i] {
			next.dirty[k] = true
			next.coins.RestoreMissingOutpoint([32]byte(k[:32]), binary.LittleEndian.Uint32(k[32:]), e)
		}
	}
	return next, nil
}

// Do not revalidate or redownload the shared prefix.
// Equal work keeps the current chain. Disconnected spends must qualify again.
func (c *regChain) activate(fork int, branch []*wire.ParsedBlock) (int, error) {
	if fork < 0 || fork > len(c.blocks) || fork+len(branch) > regMaxHeight {
		return 0, errors.New("fork range")
	}
	// Validation can hydrate a deep suffix even if the fork loses.
	// Release those temporary references on ties and errors as well.
	if c.cold != nil && fork < c.prefix {
		lo, hi := max(0, fork-hotDepth), max(0, c.prefix-hotDepth)
		defer clear(c.blocks[lo:hi])
		defer clear(c.undo[lo:hi])
	}
	next, err := c.stage(fork, len(branch))
	if err != nil {
		return 0, err
	}
	for _, b := range branch {
		if err := next.connect(b); err != nil {
			return 0, fmt.Errorf("connect %d: %w", len(next.ids), err)
		}
	}
	if c.disk && c.cold.fault != nil {
		return 0, errState
	}
	if next.work.Cmp(c.work) <= 0 {
		return 0, nil
	}
	// A detached parent may be needed by a still-unconfirmed child.
	// Both lists are topologically ordered. Invalidated subtrees drop out.
	for _, b := range c.blocks[fork:] {
		for _, tx := range b.Txs[1:] {
			if raw, err := tx.Serialize(); err == nil {
				_ = next.admit(raw)
			}
		}
	}
	for _, raw := range c.ordered {
		_ = next.admit(raw)
	}
	if c.disk && c.cold.fault != nil {
		return 0, errState
	}
	depth := len(c.blocks) - fork
	// All checks have finished. Publish the overlay in one owner turn.
	if len(c.blocks) == 0 && c.coins.Count() == 0 {
		// A first sync has no older coins to merge into the staged view.
		c.coins = next.coins
	} else {
		for k := range next.dirty {
			id, n := [32]byte(k[:32]), binary.LittleEndian.Uint32(k[32:])
			if e, ok := next.coins.LookupOutpoint(id, n); ok {
				c.coins.RestoreMissingOutpoint(id, n, e)
			} else {
				c.coins.RemoveSpentOutpoint(id, n)
			}
		}
	}
	for k := range c.dirty {
		next.dirty[k] = true
	}
	next.coins = c.coins
	next.coins.DIP360RestoredHeight(int64(len(next.blocks)))
	next.parent = nil
	*c = *next
	return depth, nil
}
