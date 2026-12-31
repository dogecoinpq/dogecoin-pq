//go:build dip360regtest

package node

import (
	"bytes"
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
func (b *regWrites) clearSlot(alt, keepCache bool) error {
	// Never include M. A crash can leave a partial, invisible stage.
	for _, kind := range []byte{'B', 'R', 'H', 'K', 'P', 'c', 'u'} {
		if keepCache && (kind == 'B' || kind == 'R') {
			continue
		}
		if err := b.Batch.DeleteRange(physical(alt, []byte{kind}), physical(alt, []byte{kind + 1}), nil); err != nil {
			return err
		}
	}
	return nil
}

type regStream struct {
	idx      *regIndex
	rows     *regWrites
	page     []byte
	undo     int
	lastHash [32]byte
}

func (d *regDB) beginStream(height int) (*regStream, error) {
	if height < diskHeight || height > regMaxHeight || d.fault != nil {
		return nil, errState
	}
	rows := d.writes()
	rows.alt = !rows.alt
	rows.stage = d.db
	if err := rows.clearSlot(rows.alt, true); err != nil {
		rows.Close()
		return nil, err
	}
	return &regStream{idx: &regIndex{height: height, alt: rows.alt}, rows: rows}, nil
}

// Retain only the time window and the current fetch window. IDs and
// coin digests are retained until the candidate is fully validated.
func (st *regStream) add(c *regChain, b *wire.ParsedBlock) error {
	if c.spill == nil {
		st.bind(c)
	}
	if err := c.connect(b); err != nil {
		return err
	}
	return st.persist(c, b, false)
}

func (st *regStream) persist(c *regChain, b *wire.ParsedBlock, cached bool) error {
	i := len(c.blocks) - 1
	raw, err := wire.SerializeBlock(b)
	if err != nil {
		return err
	}
	if !cached {
		if err = st.rows.Set(regKey('B', i), raw, nil); err != nil {
			return err
		}
	}
	undo := undoRows(i+1, c.undo[i])
	st.undo += len(undo)
	if st.undo+c.spill.total > regMaxRows {
		return errState
	}
	if err = undo.delta(st.rows, nil); err != nil {
		return err
	}
	st.lastHash = regBodyHash(raw)
	st.page = appendIndexEntry(st.page, c, i, undo.seal(st.lastHash), st.undo)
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
	return st.spillCoins(c)
}

func (st *regStream) seal(c *regChain) error {
	if c.spill == nil || len(c.known) != 0 || len(c.blocks) != st.idx.height || len(st.page) != 0 {
		return errState
	}
	c.spill.parentsReady = false
	if len(c.dirty) != 0 || c.spill.view.fault != nil {
		return errState
	}
	if err := st.rows.drain(); err != nil {
		return err
	}
	if st.idx.live == nil {
		dir, err := c.spill.directory()
		if err != nil {
			return err
		}
		st.idx.live = dir
		c.spill.live = compactCoins{}
	}
	// Check the directory again on retries. Never derive a fresh
	// commitment from disk after releasing the trusted references.
	view := &regDB{db: st.rows.stage, index: st.idx}
	for i := range st.idx.live.buckets {
		if _, err := view.readBucket(i); err != nil {
			return err
		}
	}
	// Build K only after releasing per-coin state. Each archived block
	// and its undo records must match the in-memory page commitments.
	var parents streamParents
	cursor := regCursor{db: view}
	for i := 0; i < st.idx.height; i++ {
		block, _, err := view.archived(i, &cursor)
		if err != nil {
			return err
		}
		for _, tx := range block.Txs {
			id := tx.TxHash()
			parents[id[0]] = append(parents[id[0]], id)
		}
	}
	if err := parents.write(st.rows, st.idx); err != nil {
		return err
	}
	if err := st.rows.drain(); err != nil {
		return err
	}
	for i := range st.idx.parents {
		if _, err := view.shard(byte(i)); err != nil {
			return err
		}
	}
	c.spill.parents = parents
	c.spill.parentsReady = true
	return nil
}

func (d *regDB) publish(c *regChain, batch *regWrites) error {
	idx := c.staged
	if c.spill == nil || !c.spill.parentsReady || c.spill.view.fault != nil || idx.alt == d.alt() || idx.height != len(c.blocks) || idx.live == nil {
		return errState
	}
	if err := batch.clearSlot(d.alt(), false); err != nil {
		return err
	}
	batch.alt = idx.alt
	if err := batch.DeleteRange([]byte{'R'}, []byte{'S'}, nil); err != nil {
		return err
	}
	if err := batch.DeleteRange(regKey('B', idx.height), []byte{'C'}, nil); err != nil {
		return err
	}
	for i, raw := range c.ordered {
		if err := batch.Set(regKey('P', i), raw, nil); err != nil {
			return err
		}
	}
	if err := d.finishIndex(c, batch, idx); err != nil {
		return err
	}
	d.buckets, d.coinWrites = bucketCount, idx.live.count
	c.spill = nil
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
	progress := s.progress
	s.progress = nil
	var st *regStream
	var next *regChain
	var err error
	offset := 0
	if progress.matches(s.store, p) {
		st, next = progress.stream, progress.chain
		st.rows = &regWrites{Batch: s.store.db.NewBatch(), alt: st.idx.alt, stage: s.store.db}
		offset = len(next.blocks) - p.fork
		s.continued = offset
	} else {
		st, err = s.store.beginStream(total)
		if err != nil {
			return localFailure(err)
		}
		next = newRegChain()
		st.bind(next)
		// On initial sync the validated prefix can grow into the header
		// buffer. Each fetch has joined and checked its IDs before append.
		// Never expose unvalidated IDs through the chain length.
		if p.fork == 0 && len(p.sequence) == total+1 && p.sequence[0] == next.ids[0] {
			next.ids = p.sequence[:1]
		} else {
			next.ids = append(make([][32]byte, 0, total+1), next.ids[0])
		}
		next.sizes = make([]int, 1, total+1)
		next.blocks = make([]*wire.ParsedBlock, 0, total)
		next.undo = make([]map[[36]byte]store.UtxoEntry, 0, total)
	}
	defer func() { st.rows.Close(); st.rows = nil }()
	cursor := regCursor{db: s.store}
	oldBlock := func(i int) (*wire.ParsedBlock, error) {
		if b := s.blocks[i]; b != nil {
			return b, nil
		}
		b, _, err := s.store.archived(i, &cursor)
		return b, err
	}
	for i := len(next.blocks); i < p.fork; i++ {
		b, err := oldBlock(i)
		if err != nil {
			return localFailure(err)
		}
		if err = st.add(next, b); err != nil {
			return localFailure(err)
		}
	}
	for off := offset; off < len(p.ids); off += indexSpan {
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
		start := p.fork + off
		blocks := st.cached(s.store.seal, start, part)
		cached := blocks != nil
		sources := make([]*regPlan, len(part))
		if blocks == nil {
			blocks = make([]*wire.ParsedBlock, len(part))
			if err = s.fetchWindow(live, part, blocks, next.sizes[len(next.blocks)], sources); err != nil {
				return 0, err
			}
		} else {
			s.reused += len(part)
		}
		s.window = max(s.window, len(blocks))
		hashes := make([][32]byte, len(part))
		for j, work := range windowWork(blocks, start+1) {
			err = next.connectWork(work)
			if next.spill.view.fault != nil {
				return localFailure(next.spill.view.fault)
			}
			if err == nil && !st.fits(next) {
				err = errState
			}
			if err != nil {
				if sources[j] != nil {
					sources[j].failed = true
				} else if e := st.rows.stage.Delete(physical(st.idx.alt, regKey('R', start)), pebble.Sync); e != nil {
					return localFailure(e)
				}
				return 0, err
			}
			if err = st.persist(next, work.b, cached); err != nil {
				return localFailure(err)
			}
			hashes[j] = st.lastHash
		}
		if !cached {
			sum := resumeHash(s.store.seal, start, part, hashes)
			if err = st.rows.Set(regKey('R', start), sum[:], nil); err != nil {
				return localFailure(err)
			}
		}
		s.peak, s.drains = next.spill.peak, next.spill.drains
		if off+len(part) < len(p.ids) && s.limit > 0 && s.downloaded >= s.limit {
			if err = st.rows.Commit(pebble.Sync); err != nil {
				return localFailure(err)
			}
			s.progress = &streamProgress{stream: st, chain: next, seal: s.store.seal, fork: p.fork}
			s.paused = true
			return 0, nil
		}
	}
	if next.work.Cmp(s.work) <= 0 {
		return 0, nil
	}
	// Direct re-admission uses only authenticated outpoints and earlier
	// accepted pool outputs. Do this before dropping the fast coin index.
	// Orphan classification and promotion require the sealed parent set.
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
	if next.spill.view.fault != nil {
		return localFailure(next.spill.view.fault)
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
