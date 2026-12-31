//go:build dip360regtest

package node

import (
	"bytes"
	"encoding/binary"
	"slices"
)

// Sorted shards retain exact outpoints and full value commitments without
// a second hash table. Keys are public and bounded by the coin directory.
// A lookup miss is determined in memory, never by an untrusted disk row.
type coinRef struct {
	key    [36]byte
	digest [32]byte
}
type compactCoins struct {
	shards [bucketCount][]coinRef
	count  int
}

func refIndex(rows []coinRef, k [36]byte) (int, bool) {
	return slices.BinarySearchFunc(rows, k, func(r coinRef, k [36]byte) int {
		return bytes.Compare(r.key[:], k[:])
	})
}
func (m *compactCoins) find(k [36]byte) ([32]byte, bool) {
	rows := m.shards[bucketOf(k[:])]
	at, ok := refIndex(rows, k)
	if !ok {
		return [32]byte{}, false
	}
	return rows[at].digest, true
}

func (m *compactCoins) put(k [36]byte, digest [32]byte) error {
	n := bucketOf(k[:])
	rows := m.shards[n]
	i, ok := refIndex(rows, k)
	if ok {
		rows[i].digest = digest
		return nil
	}
	if len(rows) >= maxBucketRows || m.count >= regMaxRows {
		return errState
	}
	// Bound unused capacity across all 2,048 shards on large streams.
	// Keep small shards on Go's normal growth path.
	if len(rows) == cap(rows) && len(rows) >= 256 {
		grown := make([]coinRef, len(rows), min(maxBucketRows, len(rows)+64))
		copy(grown, rows)
		rows = grown
	}
	m.shards[n] = slices.Insert(rows, i, coinRef{k, digest})
	m.count++
	return nil
}
func (m *compactCoins) remove(k [36]byte) bool {
	n := bucketOf(k[:])
	rows := m.shards[n]
	i, ok := refIndex(rows, k)
	if !ok {
		return false
	}
	rows = slices.Delete(rows, i, i+1)
	if len(rows) == 0 {
		rows = nil
	} else if len(rows)*4 < cap(rows) && cap(rows) > 64 {
		rows = slices.Clone(rows)
	}
	m.shards[n] = rows
	m.count--
	return true
}

// Only a complete stream rebuild uses these partitions. Keep one ID per
// occurrence (including fully spent parents) and write the existing sorted
// K format one shard at a time. Short forks still use the delta map.
type streamParents [256][][32]byte

func (p *streamParents) write(rows *regWrites, idx *regIndex) error {
	for n, ids := range p {
		slices.SortFunc(ids, func(a, b [32]byte) int { return bytes.Compare(a[:], b[:]) })
		data := make([]byte, 0, 36*min(len(ids), regMaxRows))
		for i := 0; i < len(ids); {
			id := ids[i]
			j := i + 1
			for j < len(ids) && ids[j] == id {
				j++
			}
			if int(id[0]) != n || j-i > regMaxHeight || len(data)/36 >= regMaxRows {
				return errState
			}
			data = append(data, id[:]...)
			data = binary.LittleEndian.AppendUint32(data, uint32(j-i))
			i = j
		}
		k := regKey('K', n)
		if err := rows.Set(k, data, nil); err != nil {
			return err
		}
		idx.parents[n] = indexHash(k, data)
	}
	return nil
}
