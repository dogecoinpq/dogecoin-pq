//go:build dip360regtest

package node

import (
	"bytes"
	"cmp"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/binary"
	"encoding/hex"
	"hash"
	"slices"

	"dogego/consensus"
	"dogego/store"
	"dogego/wire"
	"github.com/cockroachdb/pebble"
)

// The v4 receipt binds a directory over native 'c' keys. Buckets are
// contiguous Pebble ranges, never a second database or a second coin copy.
const diskHeight = 4096
const bucketCount = 2048
const maxBucketRows = 8192
const maxBucketBytes = 16 << 20

type coinBucket struct {
	n      int
	digest [32]byte
}
type coinDirectory struct {
	count   int
	buckets [bucketCount]coinBucket
}

func bucketOf(key []byte) int { return int(binary.BigEndian.Uint16(key) >> 5) }
func bucketBound(i int) []byte {
	if i == 0 {
		return []byte{'c'}
	}
	if i == bucketCount {
		return []byte{'d'}
	}
	return binary.BigEndian.AppendUint16([]byte{'c'}, uint16(i<<5))
}
func (dir *coinDirectory) encode(dst []byte) []byte {
	for _, b := range dir.buckets {
		dst = binary.LittleEndian.AppendUint32(dst, uint32(b.n))
		dst = append(dst, b.digest[:]...)
	}
	return dst
}
func decodeDirectory(data []byte) (*coinDirectory, error) {
	if len(data) != 36*bucketCount {
		return nil, errState
	}
	dir := new(coinDirectory)
	for i := range dir.buckets {
		raw := binary.LittleEndian.Uint32(data)
		if raw > maxBucketRows {
			return nil, errState
		}
		n := int(raw)
		dir.count += n
		if dir.count > regMaxRows {
			return nil, errState
		}
		dir.buckets[i] = coinBucket{n, [32]byte(data[4:36])}
		data = data[36:]
	}
	return dir, nil
}
func (dir *coinDirectory) equal(other *coinDirectory) bool {
	return subtle.ConstantTimeCompare(dir.encode(nil), other.encode(nil)) == 1
}

type coinFold struct {
	h       hash.Hash
	n, size int
}

func newFold(i int) coinFold {
	h := sha256.New()
	h.Write([]byte("dogecoin-pq:dip360-regtest-coins:v4\x00"))
	h.Write(binary.LittleEndian.AppendUint32(nil, uint32(i)))
	return coinFold{h: h}
}
func (f *coinFold) add(k, v []byte) bool {
	f.n++
	f.size += len(v)
	if f.n > maxBucketRows || f.size > maxBucketBytes {
		return false
	}
	f.h.Write(k)
	f.h.Write(binary.LittleEndian.AppendUint32(nil, uint32(len(v))))
	f.h.Write(v)
	return true
}
func (f *coinFold) finish() coinBucket { return coinBucket{f.n, [32]byte(f.h.Sum(nil))} }

func buildDirectory(c *regChain) (*coinDirectory, error) {
	return foldDirectory(c, nil)
}

func foldDirectory(c *regChain, write func([]byte, []byte) bool) (*coinDirectory, error) {
	var folds [bucketCount]coinFold
	for i := range folds {
		folds[i] = newFold(i)
	}
	dir := new(coinDirectory)
	err := c.coins.DIP360Coins(func(k, v []byte) bool {
		if !folds[bucketOf(k[1:])].add(k, v) || (write != nil && !write(k, v)) {
			return false
		}
		dir.count++
		return true
	})
	if err != nil || dir.count != c.coins.Count() || dir.count > regMaxRows {
		return nil, errState
	}
	for i := range folds {
		dir.buckets[i] = folds[i].finish()
	}
	return dir, nil
}

func (d *regDB) reader() pebble.Reader {
	if d.view != nil {
		return d.view
	}
	return d.db
}

// Validate absence as well as inclusion. A damaged bucket must never be
// interpreted as an empty outpoint or be re-sealed during an update.
func (d *regDB) readBucket(i int) (regRows, error) {
	want := d.index.live.buckets[i]
	rows := make(regRows, want.n)
	f := newFold(i)
	err := d.scan(bucketBound(i), bucketBound(i+1), func(k, v []byte) error {
		if len(k) != 37 || bucketOf(k[1:]) != i || !f.add(k, v) {
			return errState
		}
		e, ok := store.DIP360DecodeCoin(v)
		if !ok || e.Height < 1 || e.Height > int64(d.index.height) || e.Value < 0 || e.Value > consensus.MaxMoney {
			return errState
		}
		rows[string(k)] = bytes.Clone(v)
		return nil
	})
	got := f.finish()
	if err != nil || got.n != want.n || subtle.ConstantTimeCompare(got.digest[:], want.digest[:]) != 1 {
		return nil, errState
	}
	return rows, nil
}
func (d *regDB) coin(k [36]byte) (store.UtxoEntry, bool) {
	if d.fault != nil {
		return store.UtxoEntry{}, false
	}
	rows, err := d.readBucket(bucketOf(k[:]))
	if err != nil {
		d.fault = err
		return store.UtxoEntry{}, false
	}
	return store.DIP360DecodeCoin(rows[string(append([]byte{'c'}, k[:]...))])
}

func sortedCoinKeys(rows regRows) []string {
	keys := make([]string, 0, len(rows))
	for k := range rows {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	return keys
}

// Only the touched ranges are read and folded. Both versions of the
// directory remain immutable for readers of earlier snapshots.
func (d *regDB) updateDisk(batch *regWrites, c *regChain, idx *regIndex) error {
	dir := *d.index.live
	var groups [bucketCount][][36]byte
	for k := range c.dirty {
		i := bucketOf(k[:])
		groups[i] = append(groups[i], k)
	}
	d.coinWrites = 0
	for i, keys := range groups {
		if len(keys) == 0 {
			continue
		}
		rows, err := d.readBucket(i)
		if err != nil {
			return err
		}
		changed := false
		for _, k := range keys {
			key := append([]byte{'c'}, k[:]...)
			old := rows[string(key)]
			e, ok := c.coins.LookupOutpoint([32]byte(k[:32]), binary.LittleEndian.Uint32(k[32:]))
			if ok {
				v := store.DIP360CoinValue(e)
				if bytes.Equal(old, v) {
					continue
				}
				if err = batch.Set(key, v, nil); err != nil {
					return err
				}
				rows[string(key)] = v
			} else {
				if old == nil {
					continue
				}
				if err = batch.Delete(key, nil); err != nil {
					return err
				}
				delete(rows, string(key))
			}
			d.coinWrites++
			changed = true
		}
		if !changed {
			continue
		}
		f := newFold(i)
		for _, k := range sortedCoinKeys(rows) {
			if !f.add([]byte(k), rows[k]) {
				return errState
			}
		}
		dir.count += len(rows) - dir.buckets[i].n
		dir.buckets[i] = f.finish()
		d.buckets++
	}
	idx.live = &dir
	return nil
}

// Core's hash_serialized starts with the current tip. It cannot reuse a
// prefix from the previous block. Stream it only for explicit comparisons,
// keeping one verified range in memory. The v4 receipt is a separate digest.
func (d *regDB) coreStats(tip [32]byte) (string, error) {
	h := sha256.New()
	h.Write(tip[:])
	for i := 0; i < bucketCount; i++ {
		rows, err := d.readBucket(i)
		if err != nil {
			return "", err
		}
		keys := sortedCoinKeys(rows)
		for len(keys) > 0 {
			id := keys[0][1:33]
			n := 1
			for n < len(keys) && keys[n][1:33] == id {
				n++
			}
			group := keys[:n]
			keys = keys[n:]
			// Core orders output numbers numerically, not by little-endian bytes.
			number := func(k string) uint32 { return binary.LittleEndian.Uint32([]byte(k[33:])) }
			slices.SortFunc(group, func(a, b string) int { return cmp.Compare(number(a), number(b)) })
			h.Write([]byte(id))
			for _, k := range group {
				v := rows[k]
				wire.WriteVarInt(h, uint64(number(k))+1)
				h.Write(v[:8])
				wire.WriteVarInt(h, uint64(len(v)-13))
				h.Write(v[13:])
			}
			wire.WriteVarInt(h, 0)
		}
	}
	result := sha256.Sum256(h.Sum(nil))
	slices.Reverse(result[:])
	return hex.EncodeToString(result[:]), nil
}

// Rebuild only the derived rows. The source history, undo, parent counts,
// pool, generation, external receipt and floor have already been checked.
// A failed directory comparison leaves the batch completely unpublished.
func (d *regDB) repairCoins(c *regChain) error {
	if !d.repair || d.fast || d.replayed != d.index.height {
		return errState
	}
	batch := d.writes()
	defer batch.Close()
	if err := batch.DeleteRange([]byte{'c'}, []byte{'d'}, nil); err != nil {
		return err
	}
	var writeErr error
	dir, err := foldDirectory(c, func(k, v []byte) bool {
		writeErr = batch.Set(k, v, nil)
		return writeErr == nil
	})
	if writeErr != nil {
		return writeErr
	}
	if err != nil || !dir.equal(d.index.live) {
		return errState
	}
	if err = batch.Commit(pebble.Sync); err != nil {
		return err
	}
	for i := range dir.buckets {
		if _, err = d.readBucket(i); err != nil {
			return err
		}
	}
	d.coinWrites = dir.count
	return nil
}
