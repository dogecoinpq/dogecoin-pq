//go:build dip360regtest

package node

import (
	"crypto/subtle"
	"encoding/binary"
	"testing"

	"github.com/cockroachdb/pebble"
)

func TestDIP360Compact(t *testing.T) {
	var coins compactCoins
	var k [36]byte
	key := func(n int) [36]byte {
		binary.BigEndian.PutUint32(k[32:], uint32(n))
		return k
	}
	digest := func(k [36]byte) [32]byte { return indexHash(k[:], []byte{9}) }
	// Outpoints with a common txid, appended out of order in a full shard.
	for j := 0; j < maxBucketRows; j++ {
		id := key(j * 73 % maxBucketRows)
		if err := coins.put(id, digest(id)); err != nil {
			t.Fatal(err)
		}
	}
	if coins.put(key(maxBucketRows), [32]byte{}) == nil || coins.count != maxBucketRows {
		t.Fatal("shard overflow")
	}
	for j := 0; j < maxBucketRows; j++ {
		id := key(j)
		want := digest(id)
		got, ok := coins.find(id)
		if !ok || subtle.ConstantTimeCompare(want[:], got[:]) != 1 {
			t.Fatal("lost outpoint")
		}
	}
	if err := coins.put(key(10), [32]byte{7}); err != nil || coins.count != maxBucketRows {
		t.Fatal("replacement grew shard")
	}
	if got, ok := coins.find(key(10)); !ok || got[0] != 7 {
		t.Fatal("stale digest")
	}
	for j := 0; j < maxBucketRows; j++ {
		if !coins.remove(key(j)) || coins.remove(key(j)) {
			t.Fatal("wrong delete count")
		}
	}
	if coins.count != 0 || coins.shards[0] != nil {
		t.Fatal("empty shard retained")
	}
	k[0], k[1] = 255, 255
	if err := coins.put(k, digest(k)); err != nil || len(coins.shards[bucketCount-1]) != 1 {
		t.Fatal("last shard")
	}
	// Both writers must produce byte-identical parent shard commitments.
	db, err := pebble.Open(t.TempDir(), &pebble.Options{})
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	d := &regDB{db: db}
	writes := d.writes()
	defer writes.Close()
	var parents streamParents
	counts := make(map[[32]byte]int)
	for _, id := range [][32]byte{{255, 2}, {}, {1}, {255, 1}, {255, 2}, {}, {255, 2}} {
		parents[id[0]] = append(parents[id[0]], id)
		counts[id]++
	}
	a, b := new(regIndex), new(regIndex)
	if err := d.updateParents(writes, a, counts); err != nil {
		t.Fatal(err)
	}
	if err := parents.write(writes, b); err != nil {
		t.Fatal(err)
	}
	for i := range a.parents {
		if subtle.ConstantTimeCompare(a.parents[i][:], b.parents[i][:]) != 1 {
			t.Fatal("noncanonical parent count")
		}
	}
	c := newRegChain()
	c.spill = &regSpill{parents: parents}
	if !c.knownParent([32]byte{255, 3}) {
		t.Fatal("unsealed stage established absence")
	}
	c.spill.parentsReady = true
	if !c.knownParent([32]byte{255, 2}) || c.knownParent([32]byte{255, 3}) {
		t.Fatal("staged parent membership")
	}
	// Exchange two different indices of a single txid at the row cap.
	st, err := d.beginStream(diskHeight)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { st.rows.Close() }()
	staged := newRegChain()
	st.bind(staged)
	block := indexBlock(t, staged)
	if err = staged.connect(block); err != nil {
		t.Fatal(err)
	}
	var point [36]byte
	txid := block.Txs[0].TxHash()
	copy(point[:], txid[:])
	for i := 1; i <= maxBucketRows; i++ {
		binary.LittleEndian.PutUint32(point[32:], uint32(i))
		if err = staged.spill.live.put(point, digest(point)); err != nil {
			t.Fatal(err)
		}
	}
	// The last existing index is spent. The new coinbase creates index zero.
	staged.dirty[point] = true
	staged.spill.total = maxBucketRows
	st.idx.height = len(staged.blocks)
	if err = st.spillCoins(staged); err != nil {
		t.Fatal(err)
	}
	if _, ok := staged.spill.live.find(point); ok {
		t.Fatal("spent index survived")
	}
	clear(point[32:])
	if _, ok := staged.spill.lookup(point); !ok || staged.spill.live.count != maxBucketRows {
		t.Fatal("full shard exchange failed")
	}
	session := regSession{regChain: newRegChain(), progress: &streamProgress{}}
	if _, err = session.applyPlans([]*regPlan{{}}); err != nil || session.progress != nil {
		t.Fatal("retained obsolete progress")
	}
	t.Log("full shard exchange, replacement, deletion, terminal bucket and duplicate parent counts checked")
}
