//go:build dip360regtest

package node

import (
	"bytes"
	"context"
	"errors"

	"dogego/store"
	"dogego/wire"
	"github.com/cockroachdb/pebble"
)

// The metadata row M selects one of two disjoint sets of logical keys.
// v1-v4 retain their original bytes. v5 uses the same v4 directory with
// a distinct receipt and a prefixed key space. Only M publishes a stage.
const streamThreshold = 16384
const streamBatchBytes = 4 << 20
const alternate = 0x80

func physical(alt bool, key []byte) []byte {
	if !alt || bytes.Equal(key, []byte("M")) {
		return key
	}
	return append([]byte{alternate}, key...)
}
func (d *regDB) alt() bool { return d.index != nil && d.index.alt }

type regWrites struct {
	*pebble.Batch
	alt   bool
	stage *pebble.DB
}

func (d *regDB) writes() *regWrites { return &regWrites{Batch: d.db.NewBatch(), alt: d.alt()} }
func (b *regWrites) Set(k, v []byte, o *pebble.WriteOptions) error {
	if err := b.Batch.Set(physical(b.alt, k), v, o); err != nil {
		return err
	}
	if b.stage != nil && b.Len() >= streamBatchBytes {
		return b.drain()
	}
	return nil
}
func (b *regWrites) Delete(k []byte, o *pebble.WriteOptions) error {
	return b.Batch.Delete(physical(b.alt, k), o)
}
func (b *regWrites) DeleteRange(lo, hi []byte, o *pebble.WriteOptions) error {
	return b.Batch.DeleteRange(physical(b.alt, lo), physical(b.alt, hi), o)
}
func (b *regWrites) drain() error {
	if b.stage == nil {
		return errState
	}
	if err := b.Commit(pebble.NoSync); err != nil {
		return err
	}
	b.Batch.Close()
	b.Batch = b.stage.NewBatch()
	return nil
}
func (b *regWrites) clearSlot(alt bool) error {
	// Never include M. A crash can leave a partial, invisible stage.
	for _, kind := range []byte{'B', 'H', 'K', 'P', 'c', 'u'} {
		if err := b.Batch.DeleteRange(physical(alt, []byte{kind}), physical(alt, []byte{kind + 1}), nil); err != nil {
			return err
		}
	}
	return nil
}

type regStream struct {
	idx  *regIndex
	rows *regWrites
	page []byte
	undo int
}

func (d *regDB) beginStream(height int) (*regStream, error) {
	if height < diskHeight || height > regMaxHeight || d.fault != nil {
		return nil, errState
	}
	rows := d.writes()
	rows.alt = !rows.alt
	rows.stage = d.db
	if err := rows.clearSlot(rows.alt); err != nil {
		rows.Close()
		return nil, err
	}
	return &regStream{idx: &regIndex{height: height, alt: rows.alt}, rows: rows}, nil
}

// Retain only the time window and the current fetch window. IDs and
// native coins are still needed until the candidate is fully validated.
func (st *regStream) add(c *regChain, b *wire.ParsedBlock) error {
	if err := c.connect(b); err != nil {
		return err
	}
	return st.persist(c, b)
}

func (st *regStream) persist(c *regChain, b *wire.ParsedBlock) error {
	i := len(c.blocks) - 1
	raw, err := wire.SerializeBlock(b)
	if err != nil {
		return err
	}
	if err = st.rows.Set(regKey('B', i), raw, nil); err != nil {
		return err
	}
	undo := undoRows(i+1, c.undo[i])
	st.undo += len(undo)
	if st.undo+c.coins.Count() > regMaxRows {
		return errState
	}
	if err = undo.delta(st.rows, nil); err != nil {
		return err
	}
	st.page = appendIndexEntry(st.page, c, i, undo.seal(regBodyHash(raw)), st.undo)
	if (i+1)%indexSpan == 0 || i+1 == st.idx.height {
		k := regKey('H', i/indexSpan)
		if err = st.rows.Set(k, st.page, nil); err != nil {
			return err
		}
		st.idx.pages = append(st.idx.pages, indexHash(k, st.page))
		st.page = st.page[:0]
	}
	if i >= hotDepth {
		c.blocks[i-hotDepth] = nil
		c.undo[i-hotDepth] = nil
	}
	clear(c.dirty)
	return nil
}

func (st *regStream) seal(c *regChain) error {
	if len(c.blocks) != st.idx.height || len(st.page) != 0 {
		return errState
	}
	// Build from the candidate alone, never merge old parent counts.
	if err := new(regDB).updateParents(st.rows, st.idx, c.known); err != nil {
		return err
	}
	var writeErr error
	dir, err := foldDirectory(c, func(k, v []byte) bool {
		writeErr = st.rows.Set(k, v, nil)
		return writeErr == nil
	})
	if writeErr != nil {
		return writeErr
	}
	if err != nil {
		return err
	}
	st.idx.live = dir
	if err = st.rows.drain(); err != nil {
		return err
	}
	// Detect damaged or missing staged rows before publishing the receipt.
	view := &regDB{db: st.rows.stage, index: st.idx}
	return view.scrubRows(context.Background())
}

func (d *regDB) publish(c *regChain, batch *regWrites) error {
	idx := c.staged
	if idx.alt == d.alt() || idx.height != len(c.blocks) || idx.live == nil {
		return errState
	}
	if err := batch.clearSlot(d.alt()); err != nil {
		return err
	}
	batch.alt = idx.alt
	for i, raw := range c.ordered {
		if err := batch.Set(regKey('P', i), raw, nil); err != nil {
			return err
		}
	}
	if err := d.finishIndex(c, batch, idx); err != nil {
		return err
	}
	d.buckets, d.coinWrites = bucketCount, idx.live.count
	c.staged = nil
	return nil
}

// Long forks rebuild their common prefix locally. This avoids hydrating
// a million undo maps and never mutates the active branch on a failed
// fetch, invalid candidate, or validated equal-work tie.
func (s *regSession) stream(plans []*regPlan) (int, error) {
	p := plans[0]
	total := p.fork + len(p.ids)
	// All eligible headers have the same fixed target. Unlike short
	// forks, streamed ties have no resident side cache to reuse.
	if total <= len(s.blocks) {
		return 0, nil
	}
	localFailure := func(err error) (int, error) {
		s.store.fault = err
		return 0, err
	}
	st, err := s.store.beginStream(total)
	if err != nil {
		return localFailure(err)
	}
	defer func() { st.rows.Close() }()
	next := newRegChain()
	next.ids = append(make([][32]byte, 0, total+1), next.ids[0])
	next.sizes = make([]int, 1, total+1)
	next.blocks = make([]*wire.ParsedBlock, 0, total)
	next.undo = make([]map[[36]byte]store.UtxoEntry, 0, total)
	cursor := regCursor{db: s.store}
	oldBlock := func(i int) (*wire.ParsedBlock, error) {
		if b := s.blocks[i]; b != nil {
			return b, nil
		}
		b, _, err := s.store.archived(i, &cursor)
		return b, err
	}
	for i := 0; i < p.fork; i++ {
		b, err := oldBlock(i)
		if err != nil {
			return localFailure(err)
		}
		if err = st.add(next, b); err != nil {
			return localFailure(err)
		}
	}
	for off := 0; off < len(p.ids); off += indexSpan {
		part := p.ids[off:min(off+indexSpan, len(p.ids))]
		live := make([]*regPlan, 0, len(plans))
		for _, q := range plans {
			if !q.failed {
				live = append(live, q)
			}
		}
		if len(live) == 0 {
			return 0, errors.New("no remaining body source")
		}
		blocks := make([]*wire.ParsedBlock, len(part))
		sources := make([]*regPlan, len(part))
		if err = s.fetchWindow(live, part, blocks, next.sizes[len(next.blocks)], sources); err != nil {
			return 0, err
		}
		s.window = max(s.window, len(blocks))
		for j, b := range blocks {
			// Attribute invalid bodies to their actual sender, including
			// reassigned batches. Local storage errors stop the owner.
			if err = next.connect(b); err != nil {
				sources[j].failed = true
				return 0, err
			}
			if st.undo+len(next.undo[len(next.undo)-1])+next.coins.Count() > regMaxRows {
				sources[j].failed = true
				return 0, errState
			}
			if err = st.persist(next, b); err != nil {
				return localFailure(err)
			}
		}
	}
	if next.work.Cmp(s.work) <= 0 {
		return 0, nil
	}
	for i := p.fork; i < len(s.blocks); i++ {
		b, err := oldBlock(i)
		if err != nil {
			return localFailure(err)
		}
		for _, tx := range b.Txs[1:] {
			raw, err := tx.Serialize()
			if err != nil {
				return localFailure(err)
			}
			_ = next.admit(raw)
		}
	}
	for _, raw := range s.ordered {
		_ = next.admit(raw)
	}
	if err = st.seal(next); err != nil {
		return localFailure(err)
	}
	detached := len(s.blocks) - p.fork
	next.staged = st.idx
	s.regChain = next
	s.side = nil
	return detached, nil
}
