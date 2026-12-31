//go:build dip360regtest

package node

import (
	"bytes"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/binary"
	"encoding/hex"
	"maps"
	"math/big"
	"slices"

	"dogego/store"
	"dogego/wire"
	"github.com/cockroachdb/pebble"
)

// A v3 directory commits to short pages and 256 transaction-ID shards.
// Bodies and undo rows stay in their own key spaces. Only heights on the
// requested path need to be materialized after a receipt-bound restart.
const indexSpan = 256
const indexWidth = 72 // block ID, body/undo digest, cumulative bytes and undo count
const hotDepth = 11

type regIndex struct {
	alt     bool
	live    *coinDirectory
	height  int
	pages   [][32]byte
	parents [256][32]byte
}

func indexHash(key, data []byte) [32]byte {
	h := sha256.New()
	h.Write([]byte("dogecoin-pq:dip360-regtest-index:v3\x00"))
	h.Write(key)
	h.Write(data)
	return [32]byte(h.Sum(nil))
}

func (idx *regIndex) metadata(c *regChain, epoch uint64) ([]byte, [32]byte, error) {
	b := binary.LittleEndian.AppendUint64([]byte{3}, epoch)
	b = binary.LittleEndian.AppendUint32(b, uint32(idx.height))
	for _, h := range idx.pages {
		b = append(b, h[:]...)
	}
	for _, h := range idx.parents {
		b = append(b, h[:]...)
	}
	// Core's hash_serialized omits coin height and coinbase status.
	// Bind canonical native rows, including both maturity fields.
	h := sha256.New()
	if idx.live != nil {
		b[0] = 4
		if idx.alt {
			b[0] = 5
		}
		b = idx.live.encode(b)
		h.Write([]byte("dogecoin-pq:dip360-regtest-view:v4\x00"))
	} else {
		h.Write([]byte("dogecoin-pq:dip360-regtest-view:v3\x00"))
	}
	h.Write(regMagic[:])
	h.Write(c.ids[0][:])
	h.Write(c.ids[len(c.ids)-1][:])
	if idx.live == nil {
		h.Write(binary.LittleEndian.AppendUint32(nil, uint32(c.coins.Count())))
		if err := c.coins.DIP360Coins(func(k, v []byte) bool {
			h.Write(k)
			h.Write(binary.LittleEndian.AppendUint32(nil, uint32(len(v))))
			h.Write(v)
			return true
		}); err != nil {
			return nil, [32]byte{}, err
		}
	}
	for _, raw := range c.ordered {
		h.Write(binary.LittleEndian.AppendUint32(nil, uint32(len(raw))))
		h.Write(raw)
	}
	base := [32]byte(h.Sum(nil))
	seal := indexHash(base[:], b)
	return append(b, seal[:]...), seal, nil
}

func (d *regDB) get(key []byte, limit int) ([]byte, error) {
	v, closer, err := d.reader().Get(physical(d.alt(), key))
	if err != nil {
		return nil, errState
	}
	if len(v) > limit {
		closer.Close()
		return nil, errState
	}
	out := bytes.Clone(v)
	return out, closer.Close()
}

func (d *regDB) verified(kind byte, n, limit int, want [32]byte) ([]byte, error) {
	key := regKey(kind, n)
	raw, err := d.get(key, limit)
	if err != nil {
		return nil, err
	}
	h := indexHash(key, raw)
	if subtle.ConstantTimeCompare(want[:], h[:]) != 1 {
		return nil, errState
	}
	return raw, nil
}

func (d *regDB) page(n int) ([]byte, error) {
	if d == nil || d.index == nil || n < 0 || n >= len(d.index.pages) {
		return nil, errState
	}
	size := min(indexSpan, d.index.height-n*indexSpan) * indexWidth
	raw, err := d.verified('H', n, size, d.index.pages[n])
	if err != nil || len(raw) != size {
		return nil, errState
	}
	return raw, nil
}

// One private cursor per reader, including concurrent header workers.
type regCursor struct {
	db     *regDB
	number int
	data   []byte
}

func (r *regCursor) entry(i int) ([]byte, error) {
	if r.db == nil || r.db.index == nil || i < 0 || i >= r.db.index.height {
		return nil, errState
	}
	n := i / indexSpan
	if r.data == nil || n != r.number {
		data, err := r.db.page(n)
		if err != nil {
			return nil, err
		}
		r.data, r.number = data, n
	}
	off := (i % indexSpan) * indexWidth
	return r.data[off : off+indexWidth], nil
}
func (c *regChain) header(h int, r *regCursor) ([32]byte, int, error) {
	if h == 0 || c.blocks[h-1] != nil {
		return c.ids[h], c.sizes[h], nil
	}
	entry, err := r.entry(h - 1)
	if err != nil {
		return [32]byte{}, 0, err
	}
	return [32]byte(entry[:32]), int(binary.LittleEndian.Uint32(entry[64:])), nil
}

func (d *regDB) scan(lo, hi []byte, visit func([]byte, []byte) error) error {
	it, err := d.reader().NewIter(&pebble.IterOptions{LowerBound: physical(d.alt(), lo), UpperBound: physical(d.alt(), hi)})
	if err != nil {
		return err
	}
	defer it.Close()
	for ok := it.First(); ok; ok = it.Next() {
		key := it.Key()
		if d.alt() {
			key = key[1:]
		}
		if err = visit(key, it.Value()); err != nil {
			return err
		}
	}
	return it.Error()
}

func (d *regDB) archived(i int, r *regCursor) (*wire.ParsedBlock, regRows, error) {
	entry, err := r.entry(i)
	if err != nil {
		return nil, nil, err
	}
	raw, err := d.get(regKey('B', i), regMaxBlock)
	if err != nil {
		return nil, nil, err
	}
	d.reads++
	rows := make(regRows)
	err = d.scan(regKey('u', i+1), regKey('u', i+2), func(k, v []byte) error {
		if len(rows) >= 32*8 || len(k) != 41 || len(v) > 10013 {
			return errState
		}
		rows[string(k)] = bytes.Clone(v)
		return nil
	})
	digest := rows.seal(regBodyHash(raw))
	if err != nil || subtle.ConstantTimeCompare(digest[:], entry[32:64]) != 1 {
		return nil, nil, errState
	}
	b, err := wire.ParseBlock(raw)
	if err != nil || wire.VerifyBlockHeaderHash(b, [32]byte(entry[:32])) != nil {
		return nil, nil, errState
	}
	return b, rows, nil
}

func (c *regChain) hydrate(i int) error {
	if c.blocks[i] != nil {
		return nil
	}
	r := regCursor{db: c.cold}
	b, rows, err := c.cold.archived(i, &r)
	if err != nil {
		return err
	}
	id, size, err := c.header(i+1, &r)
	if err != nil {
		return err
	}
	prev, _, err := c.header(i, &r)
	if err != nil || b.Header.PrevBlock != prev || size > regHistoryMax {
		return errState
	}
	c.undo[i] = make(map[[36]byte]store.UtxoEntry)
	for k, v := range rows {
		if err = c.loadCoin([]byte(k), v); err != nil {
			return err
		}
	}
	c.blocks[i], c.ids[i+1], c.sizes[i+1] = b, id, size
	return nil
}

func (d *regDB) shard(n byte) (map[[32]byte]int, error) {
	counts := make(map[[32]byte]int)
	if d.index == nil {
		return counts, nil
	}
	data, err := d.verified('K', int(n), regMaxRows*36, d.index.parents[n])
	if err != nil || len(data)%36 != 0 {
		return nil, errState
	}
	for len(data) > 0 {
		id := [32]byte(data[:32])
		count := int(binary.LittleEndian.Uint32(data[32:]))
		if id[0] != n || count < 1 || count > regMaxHeight || counts[id] != 0 {
			return nil, errState
		}
		counts[id] = count
		data = data[36:]
	}
	return counts, nil
}
func (c *regChain) knownParent(id [32]byte) bool {
	if c.spill != nil {
		// An unfinished or faulted stage cannot establish absence.
		return !c.spill.parentsReady || c.spill.view.fault != nil || slices.Contains(c.spill.parents[id[0]], id)
	}
	if c.cold == nil {
		return c.known[id] > 0
	}
	counts, err := c.cold.shard(id[0])
	// Unavailable history cannot establish an unknown parent.
	return err != nil || counts[id]+c.known[id] > 0
}

func (d *regDB) updateParents(batch *regWrites, idx *regIndex, changes map[[32]byte]int) error {
	var groups [256][][32]byte
	for id := range changes {
		groups[id[0]] = append(groups[id[0]], id)
	}
	for n, ids := range groups {
		if len(ids) == 0 && d.index != nil {
			continue
		}
		counts, err := d.shard(byte(n))
		if err != nil {
			return err
		}
		for _, id := range ids {
			counts[id] += changes[id]
			if counts[id] < 0 || counts[id] > regMaxHeight {
				return errState
			}
			if counts[id] == 0 {
				delete(counts, id)
			}
		}
		keys := make([][32]byte, 0, len(counts))
		if len(counts) > regMaxRows {
			return errState
		}
		for id := range counts {
			keys = append(keys, id)
		}
		slices.SortFunc(keys, func(a, b [32]byte) int { return bytes.Compare(a[:], b[:]) })
		data := make([]byte, 0, len(keys)*36)
		for _, id := range keys {
			data = append(data, id[:]...)
			data = binary.LittleEndian.AppendUint32(data, uint32(counts[id]))
		}
		key := regKey('K', n)
		if err = batch.Set(key, data, nil); err != nil {
			return err
		}
		idx.parents[n] = indexHash(key, data)
	}
	return nil
}

func (d *regDB) restoreIndex(raw, floor []byte, expected string) (*regChain, error) {
	d.epoch = binary.LittleEndian.Uint64(raw[1:9])
	height := int(binary.LittleEndian.Uint32(raw[9:13]))
	if height < indexSpan || height > regMaxHeight || d.epoch == 0 {
		return nil, errState
	}
	n := (height + indexSpan - 1) / indexSpan
	size := 13 + (n+256+1)*32
	if raw[0] == 4 || raw[0] == 5 {
		if height < diskHeight {
			return nil, errState
		}
		size += bucketCount * 36
	}
	if len(raw) != size {
		return nil, errState
	}
	idx := &regIndex{alt: raw[0] == 5, height: height, pages: make([][32]byte, n)}
	data := raw[13:]
	for i := range idx.pages {
		idx.pages[i] = [32]byte(data[:32])
		data = data[32:]
	}
	for i := range idx.parents {
		idx.parents[i] = [32]byte(data[:32])
		data = data[32:]
	}
	if raw[0] == 4 || raw[0] == 5 {
		var err error
		idx.live, err = decodeDirectory(data[:bucketCount*36])
		if err != nil {
			return nil, err
		}
		data = data[bucketCount*36:]
	}
	d.index = idx
	d.fast = expected != "" && !d.repair
	if expected != "" {
		var want [32]byte
		if len(expected) != 64 {
			return nil, errRollback
		}
		if _, err := hex.Decode(want[:], []byte(expected)); err != nil || subtle.ConstantTimeCompare(want[:], data) != 1 {
			return nil, errRollback
		}
	}
	if d.repair && (idx.live == nil || len(floor) != 32 || subtle.ConstantTimeCompare(floor, data) != 1) {
		return nil, errRollback
	}
	c := newRegChain()
	c.cold = d
	if d.fast {
		c.blocks = make([]*wire.ParsedBlock, height)
		c.undo = make([]map[[36]byte]store.UtxoEntry, height)
		c.ids = append(c.ids, make([][32]byte, height)...)
		c.sizes = make([]int, height+1)
		c.work.Mul(c.work, big.NewInt(int64(height+1)))
		for i := height - hotDepth; i < height; i++ {
			if err := c.hydrate(i); err != nil {
				return nil, err
			}
		}
	} else {
		if err := d.replayIndex(c); err != nil {
			return nil, err
		}
	}
	// A trusted receipt authenticates the directory. Unanchored opens
	// still compare all native rows against independently replayed coins.
	if idx.live != nil && d.fast {
		c.disk = true
	} else if !d.repair {
		count, total := 0, 0
		err := d.scan([]byte{'c'}, []byte{'d'}, func(k, v []byte) error {
			count++
			total += len(v)
			if len(k) != 37 || count > regMaxRows || total > 2*regHistoryMax {
				return errState
			}
			if d.fast {
				return c.loadCoin(k, v)
			}
			e, ok := c.coins.LookupOutpoint([32]byte(k[1:33]), binary.LittleEndian.Uint32(k[33:]))
			if !ok || !bytes.Equal(v, store.DIP360CoinValue(e)) {
				return errState
			}
			return nil
		})
		if err != nil || count != c.coins.Count() {
			return nil, errState
		}
		if idx.live != nil {
			want, err := buildDirectory(c)
			if err != nil || !want.equal(idx.live) {
				return nil, errState
			}
		}
	}
	c.coins.DIP360RestoredHeight(int64(height))
	err := d.scan([]byte{'P'}, []byte{'Q'}, func(k, v []byte) error {
		if !bytes.Equal(k, regKey('P', len(c.ordered))) || len(v) > regMaxBlock {
			return errState
		}
		return c.admit(bytes.Clone(v))
	})
	if err != nil || d.fault != nil {
		return nil, errState
	}
	_, d.seal, err = idx.metadata(c, d.epoch)
	if err != nil {
		return nil, err
	}
	if subtle.ConstantTimeCompare(d.seal[:], data) != 1 {
		return nil, errState
	}
	if err = d.finishFloor(floor); err != nil {
		return nil, err
	}
	if d.repair {
		if err = d.repairCoins(c); err != nil {
			return nil, err
		}
	}
	d.pool = slices.Clone(c.ordered)
	d.metaHash = indexHash([]byte("M"), raw)
	d.opened = d.reads
	c.freeze(d)
	return c, nil
}

func undoRows(height int, undo map[[36]byte]store.UtxoEntry) regRows {
	rows := make(regRows, len(undo))
	for k, e := range undo {
		rows[string(append(regKey('u', height), k[:]...))] = store.DIP360CoinValue(e)
	}
	return rows
}

// Without an independent receipt, derive the complete state again.
func (d *regDB) replayIndex(c *regChain) error {
	r := regCursor{db: d}
	undoCount := 0
	for i := 0; i < d.index.height; i++ {
		b, rows, err := d.archived(i, &r)
		if err != nil || c.connect(b) != nil {
			return errState
		}
		if i >= hotDepth {
			c.blocks[i-hotDepth] = nil
			c.undo[i-hotDepth] = nil
		}
		clear(c.dirty)
		d.replayed++
		undoCount += len(rows)
		entry, err := r.entry(i)
		if err != nil || int(binary.LittleEndian.Uint32(entry[64:])) != c.sizes[i+1] || int(binary.LittleEndian.Uint32(entry[68:])) != undoCount || !maps.EqualFunc(rows, undoRows(i+1, c.undo[i]), bytes.Equal) {
			return errState
		}
	}
	if undoCount+c.coins.Count() > regMaxRows {
		return errState
	}
	for i := range d.index.parents {
		counts, err := d.shard(byte(i))
		if err != nil {
			return err
		}
		for id, v := range counts {
			if c.known[id] != v {
				return errState
			}
			delete(c.known, id)
		}
	}
	if len(c.known) != 0 {
		return errState
	}
	return nil
}

func (c *regChain) freeze(d *regDB) {
	c.cold = d
	if d.index.live != nil {
		c.disk = true
		c.coins = store.NewUtxoCache()
		c.coins.DIP360RestoredHeight(int64(len(c.blocks)))
	}
	c.prefix = len(c.blocks)
	// Release the first sync's large overlay tables as well as the coins.
	c.known = make(map[[32]byte]int)
	c.dirty = make(map[[36]byte]bool)
	for i := 0; i < len(c.blocks)-hotDepth; i++ {
		c.blocks[i], c.undo[i] = nil, nil
	}
}

func (d *regDB) commitIndex(c *regChain, batch *regWrites) error {
	h := len(c.blocks)
	if h > regMaxHeight {
		return errState
	}
	first := c.prefix
	idx := &regIndex{height: h, pages: make([][32]byte, (h+indexSpan-1)/indexSpan)}
	if d.index == nil {
		first = 0 // one-time upgrade of an already verified legacy view
	} else {
		if first > d.index.height || h < d.index.height {
			return errState
		}
		copy(idx.pages, d.index.pages)
		idx.parents = d.index.parents
		idx.alt = d.index.alt
	}
	// Indexing starts at genesis on upgrade, but already committed
	// bodies and native rows in the common prefix stay in place.
	undoFirst := c.prefix
	if d.index == nil && len(d.rows) == 0 {
		undoFirst = 0
	}
	if undoFirst < h {
		if err := batch.DeleteRange(regKey('u', undoFirst+1), regKey('u', h+1), nil); err != nil {
			return err
		}
	}
	undoCount := 0
	if first > 0 {
		r := regCursor{db: d}
		last, err := r.entry(first - 1)
		if err != nil {
			return err
		}
		undoCount = int(binary.LittleEndian.Uint32(last[68:]))
	}
	for i := first; i < h; {
		n := i / indexSpan
		var page []byte
		if offset := i % indexSpan; offset != 0 {
			old, err := d.page(n)
			if err != nil || len(old) < offset*indexWidth {
				return errState
			}
			page = old[:offset*indexWidth]
		}
		for ; i < h && i/indexSpan == n; i++ {
			var bodyHash [32]byte
			if i < c.prefix {
				if i >= len(d.hashes) {
					return errState
				}
				bodyHash = d.hashes[i]
			} else {
				raw, err := wire.SerializeBlock(c.blocks[i])
				if err != nil {
					return err
				}
				if err = batch.Set(regKey('B', i), raw, nil); err != nil {
					return err
				}
				bodyHash = regBodyHash(raw)
			}
			rows := undoRows(i+1, c.undo[i])
			if i >= undoFirst {
				if err := rows.delta(batch, nil); err != nil {
					return err
				}
			}
			undoCount += len(rows)
			sum := rows.seal(bodyHash)
			page = appendIndexEntry(page, c, i, sum, undoCount)
		}
		key := regKey('H', n)
		idx.pages[n] = indexHash(key, page)
		if err := batch.Set(key, page, nil); err != nil {
			return err
		}
	}
	if c.coins.Count()+undoCount > regMaxRows {
		return errState
	}
	if err := d.updateParents(batch, idx, c.known); err != nil {
		return err
	}
	d.buckets = 0
	if c.disk {
		if err := d.updateDisk(batch, c, idx); err != nil {
			return err
		}
	} else {
		if err := d.updateCoins(batch, c); err != nil {
			return err
		}
		if h >= diskHeight {
			var err error
			idx.live, err = buildDirectory(c)
			if err != nil {
				return err
			}
			d.buckets = bucketCount
		}
	}
	if idx.live != nil && idx.live.count+undoCount > regMaxRows {
		return errState
	}
	if err := d.updatePool(batch, c); err != nil {
		return err
	}
	return d.finishIndex(c, batch, idx)
}

func (d *regDB) finishIndex(c *regChain, batch *regWrites, idx *regIndex) error {
	h := len(c.blocks)
	meta, seal, err := idx.metadata(c, d.epoch+1)
	if err != nil {
		return err
	}
	if err := d.flush(batch, meta, seal); err != nil {
		return err
	}
	d.metaHash = indexHash([]byte("M"), meta)
	d.index = idx
	d.written = h - c.prefix
	d.blocks, d.rows, d.hashes = nil, nil, nil
	d.pool = slices.Clone(c.ordered)
	c.freeze(d)
	return nil
}

func (d *regDB) updateCoins(batch *regWrites, c *regChain) error {
	d.coinWrites = 0
	if d.index == nil && len(d.rows) == 0 {
		// Fresh or legacy body-only state has no native view to update.
		if err := batch.DeleteRange([]byte{'c'}, []byte{'d'}, nil); err != nil {
			return err
		}
		var writeErr error
		err := c.coins.DIP360Coins(func(k, v []byte) bool {
			writeErr = batch.Set(k, v, nil)
			d.coinWrites++
			return writeErr == nil
		})
		if err != nil {
			return err
		}
		return writeErr
	}
	for k := range c.dirty {
		key := append([]byte{'c'}, k[:]...)
		e, ok := c.coins.LookupOutpoint([32]byte(k[:32]), binary.LittleEndian.Uint32(k[32:]))
		var err error
		if ok {
			err = batch.Set(key, store.DIP360CoinValue(e), nil)
		} else {
			err = batch.Delete(key, nil)
		}
		if err != nil {
			return err
		}
		d.coinWrites++
	}
	return nil
}

func appendIndexEntry(page []byte, c *regChain, i int, sum [32]byte, undoCount int) []byte {
	page = append(page, c.ids[i+1][:]...)
	page = append(page, sum[:]...)
	page = binary.LittleEndian.AppendUint32(page, uint32(c.sizes[i+1]))
	page = binary.LittleEndian.AppendUint32(page, uint32(undoCount))
	return page
}
