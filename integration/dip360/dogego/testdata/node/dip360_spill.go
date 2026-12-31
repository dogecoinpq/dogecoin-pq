//go:build dip360regtest

package node

import (
	"crypto/subtle"
	"encoding/binary"

	"dogego/store"
)

// Values live in the inactive slot. The in-process commitment for every
// live outpoint authenticates both its data and absence before publication.
// Never reconstruct this map from untrusted checkpoint rows.
const spillLimit = 4096

type regSpill struct {
	view         regDB
	live         compactCoins
	parents      streamParents
	parentsReady bool
	peak, drains int
	total        int
	rows, sizes  [bucketCount]int
}

// Track the exact logical view independently of flush boundaries.
// Count a spent historical coin only as undo. A same-block output
// consumed by a child is neither live nor a historical undo entry.
func (s *regSpill) change(k [36]byte, scriptBytes, delta int) bool {
	i := bucketOf(k[:])
	s.total += delta
	s.rows[i] += delta
	s.sizes[i] += delta * (13 + scriptBytes)
	return s.total >= 0 && s.rows[i] >= 0 && s.rows[i] <= maxBucketRows && s.sizes[i] >= 0 && s.sizes[i] <= maxBucketBytes
}

func (st *regStream) fits(c *regChain) bool {
	return st.undo+len(c.undo[len(c.undo)-1])+c.spill.total <= regMaxRows
}

func (st *regStream) bind(c *regChain) {
	c.spill = &regSpill{view: regDB{db: st.rows.stage, index: st.idx}}
}
func (s *regSpill) lookup(k [36]byte) (store.UtxoEntry, bool) {
	// After directory verification the compact per-coin references have
	// been released. Authenticate the whole bucket on subsequent lookups.
	if s.view.index != nil && s.view.index.live != nil {
		return s.view.coin(k)
	}
	want, exists := s.live.find(k)
	if !exists || s.view.fault != nil {
		return store.UtxoEntry{}, false
	}
	key := append([]byte{'c'}, k[:]...)
	v, err := s.view.get(key, 10013)
	got := indexHash(key, v)
	if err == nil && subtle.ConstantTimeCompare(got[:], want[:]) == 1 {
		if coin, ok := store.DIP360DecodeCoin(v); ok {
			return coin, true
		}
	}
	s.view.fault = errState
	return store.UtxoEntry{}, false
}

func (st *regStream) spillCoins(c *regChain) error {
	s := c.spill
	if s.view.fault != nil {
		return s.view.fault
	}
	s.peak = max(s.peak, len(c.dirty))
	if len(c.dirty) < spillLimit && len(c.blocks) != st.idx.height {
		return nil
	}
	// Apply removals first. A full shard may gain and lose a row in
	// the same flush, regardless of the dirty map's iteration order.
	for k := range c.dirty {
		if s.live.remove(k) {
			if err := st.rows.Delete(append([]byte{'c'}, k[:]...), nil); err != nil {
				return err
			}
		}
	}
	for k := range c.dirty {
		e, ok := c.coins.LookupOutpoint([32]byte(k[:32]), binary.LittleEndian.Uint32(k[32:]))
		if !ok {
			continue
		}
		key := append([]byte{'c'}, k[:]...)
		v := store.DIP360CoinValue(e)
		if err := s.live.put(k, indexHash(key, v)); err != nil {
			return err
		}
		if err := st.rows.Set(key, v, nil); err != nil {
			return err
		}
	}
	if s.live.count != s.total || s.live.count+st.undo > regMaxRows {
		return errState
	}
	if err := st.rows.drain(); err != nil {
		return err
	}
	s.drains++
	clear(c.dirty)
	c.coins = store.NewUtxoCache()
	c.coins.DIP360RestoredHeight(int64(len(c.blocks)))
	return nil
}

// Reject missing, additional, modified and misplaced native rows. Only
// canonical values previously produced by this validation run can match.
func (s *regSpill) directory() (*coinDirectory, error) {
	if s.view.fault != nil {
		return nil, s.view.fault
	}
	dir := new(coinDirectory)
	var folds [bucketCount]coinFold
	for i := range folds {
		folds[i] = newFold(i)
	}
	err := s.view.scan([]byte{'c'}, []byte{'d'}, func(k, v []byte) error {
		if len(k) != 37 || len(v) > 10013 {
			return errState
		}
		want, ok := s.live.find([36]byte(k[1:]))
		got := indexHash(k, v)
		if !ok || subtle.ConstantTimeCompare(want[:], got[:]) != 1 || !folds[bucketOf(k[1:])].add(k, v) {
			return errState
		}
		dir.count++
		return nil
	})
	if err != nil || dir.count != s.live.count {
		return nil, errState
	}
	for i := range folds {
		if folds[i].n != s.rows[i] || folds[i].size != s.sizes[i] {
			return nil, errState
		}
		dir.buckets[i] = folds[i].finish()
	}
	return dir, nil
}
