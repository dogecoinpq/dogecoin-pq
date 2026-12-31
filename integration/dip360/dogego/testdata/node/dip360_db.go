//go:build dip360regtest

package node

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"slices"
	"syscall"

	"dogego/store"
	"dogego/wire"
	"github.com/cockroachdb/pebble"
	"maps"
)

const regDBPath = "dip360.pebble"
const regFloor = "dip360.floor"

var errRollback = errors.New("Regtest checkpoint does not match independent receipt")

// Keep immutable references and native coin rows from the last commit.
// Per-height block bodies and ordered pool rows are updated in one sync batch.
type regDB struct {
	repair                    bool
	view                      pebble.Reader // immutable background snapshot, otherwise use db
	fault                     error
	buckets                   int
	metaHash                  [32]byte
	index                     *regIndex
	reads, opened, coinWrites int

	db       *pebble.DB
	rows     regRows
	fast     bool
	replayed int
	dir      *os.File
	blocks   []*wire.ParsedBlock
	hashes   [][32]byte
	pool     [][]byte
	epoch    uint64
	seal     [32]byte
	written  int
}

func regKey(kind byte, index int) []byte {
	return binary.BigEndian.AppendUint32([]byte{kind}, uint32(index))
}

func regBodyHash(raw []byte) [32]byte {
	h := sha256.New()
	h.Write([]byte("dogecoin-pq:dip360-regtest-body:v1\x00"))
	h.Write(raw)
	return [32]byte(h.Sum(nil))
}

// The receipt covers the exact witness-bearing history, not only the tip.
// A generation advances on pool-only mutations too.
func regSeal(c *regChain, hashes [][32]byte, epoch uint64) [32]byte {
	h := sha256.New()
	h.Write([]byte("dogecoin-pq:dip360-regtest-db:v1\x00"))
	h.Write(regMagic[:])
	h.Write(c.ids[0][:])
	h.Write(binary.LittleEndian.AppendUint64(nil, epoch))
	h.Write(binary.LittleEndian.AppendUint32(nil, uint32(len(hashes))))
	for _, v := range hashes {
		h.Write(v[:])
	}
	h.Write([]byte(c.coins.SerializedHashLE(c.ids[len(c.ids)-1])))
	for _, raw := range c.ordered {
		h.Write(binary.LittleEndian.AppendUint32(nil, uint32(len(raw))))
		h.Write(raw)
	}
	return [32]byte(h.Sum(nil))
}

func readFloor() ([]byte, error) {
	f, err := os.OpenFile(regFloor, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil || !st.Mode().IsRegular() || st.Mode().Perm()&0077 != 0 {
		return nil, errRollback
	}
	b, err := io.ReadAll(io.LimitReader(f, 65))
	if err != nil || len(b) != 32 && len(b) != 64 {
		return nil, errRollback
	}
	return b, nil
}

func regOpen(dir *os.File, expected string) (*regDB, *regChain, error) {
	return openMode(dir, expected, false)
}

// Recovery is explicit. It never creates a database, accepts a missing
// controller receipt or guesses between generations after a torn commit.
func openMode(dir *os.File, expected string, repair bool) (*regDB, *regChain, error) {
	return openRecovery(dir, expected, repair, false)
}

// A lost local floor can be recreated only from a separately retained
// receipt. Never choose a generation from disk or overwrite a conflict.
func openRecovery(dir *os.File, expected string, repair, restoreFloor bool) (*regDB, *regChain, error) {
	if repair && restoreFloor || (repair || restoreFloor) && len(expected) != 64 {
		return nil, nil, errRollback
	}
	info, err := os.Lstat(regDBPath)
	fresh := errors.Is(err, os.ErrNotExist)
	if !fresh && (err != nil || !info.IsDir() || info.Mode().Perm()&0077 != 0) {
		return nil, nil, errState
	}
	floor, err := readFloor()
	if restoreFloor {
		if fresh || !errors.Is(err, os.ErrNotExist) {
			return nil, nil, errRollback
		}
		// Supply the independent anchor to the normal strict open. The
		// synthetic single entry cannot trigger torn-write finalization.
		floor, err = hex.DecodeString(expected)
		if err != nil {
			return nil, nil, errRollback
		}
	}
	var c *regChain
	if fresh {
		if !errors.Is(err, os.ErrNotExist) || expected != "" {
			return nil, nil, errRollback
		}
		// Import a valid v1 file once. Never fall back to it on DB errors.
		c, err = regLoad()
		if err != nil {
			return nil, nil, err
		}
		if err = os.Mkdir(regDBPath, 0700); err != nil {
			return nil, nil, err
		}
	} else {
		if err != nil {
			return nil, nil, errRollback
		}
		entries, err := os.ReadDir(regDBPath)
		if err != nil {
			return nil, nil, err
		}
		for _, e := range entries {
			if e.Type()&os.ModeSymlink != 0 {
				return nil, nil, errState
			}
		}
	}
	db, err := pebble.Open(regDBPath, &pebble.Options{ErrorIfExists: fresh, ErrorIfNotExists: !fresh})
	if err != nil {
		return nil, nil, err
	}
	d := &regDB{db: db, dir: dir, repair: repair}
	if fresh {
		err = d.commit(c)
	} else {
		c, err = d.restore(floor, expected)
		if err == nil && restoreFloor {
			if !d.fast || d.index == nil || d.index.live == nil {
				err = errRollback
			} else if err = d.scrub(context.Background()); err == nil {
				err = installFloor(dir, d.seal[:], true)
			}
		}
	}
	if err != nil {
		db.Close()
		return nil, nil, err
	}
	return d, c, nil
}

func (d *regDB) restore(floor []byte, expected string) (*regChain, error) {
	value, closer, err := d.db.Get([]byte("M"))
	if err != nil {
		return nil, errState
	}
	if d.repair && (len(value) <= 41 || (value[0] != 4 && value[0] != 5)) {
		closer.Close()
		return nil, errState
	}
	if len(value) > 41 && (value[0] == 3 || value[0] == 4 || value[0] == 5) {
		if len(value) > regMaxBlock {
			closer.Close()
			return nil, errState
		}
		raw := bytes.Clone(value)
		if err = closer.Close(); err != nil {
			return nil, err
		}
		return d.restoreIndex(raw, floor, expected)
	}
	v2 := len(value) == 41 && value[0] == 2
	if v2 {
		value = value[1:]
	}
	if len(value) != 40 {
		closer.Close()
		return nil, errState
	}
	meta := [40]byte(value)
	if err = closer.Close(); err != nil {
		return nil, err
	}
	if expected != "" {
		var want [32]byte
		if len(expected) != 64 {
			return nil, errRollback
		}
		n, err := hex.Decode(want[:], []byte(expected))
		if err != nil || n != 32 || subtle.ConstantTimeCompare(want[:], meta[8:]) != 1 {
			return nil, errRollback
		}
	}
	d.fast = v2 && expected != ""
	d.rows = make(regRows)
	it, err := d.db.NewIter(nil)
	if err != nil {
		return nil, err
	}
	defer it.Close()
	c := newRegChain()
	var pool [][]byte
	total := 0
	for valid := it.First(); valid; valid = it.Next() {
		k, v := it.Key(), it.Value()
		// An interrupted first sync can leave invisible staging rows.
		if len(k) > 0 && k[0] == alternate {
			if it.SeekGE([]byte{alternate + 1}) {
				return nil, errState // no other high-bit keys are valid
			}
			break
		}
		if len(k) > 41 || len(v) == 0 || len(v) > regMaxBlock {
			return nil, errState
		}
		total += len(k) + len(v)
		if total > 4*regStateMax {
			return nil, errState
		}
		switch {
		case bytes.Equal(k, regKey('B', len(c.blocks))):
			b, err := wire.ParseBlock(bytes.Clone(v))
			if err != nil {
				return nil, errState
			}
			raw, err := wire.SerializeBlock(b)
			if err != nil || !bytes.Equal(raw, v) {
				return nil, errState
			}
			if d.fast {
				err = c.attach(b, len(v), make(map[[36]byte]store.UtxoEntry))
			} else {
				err = c.connect(b)
				d.replayed++
			}
			if err != nil {
				return nil, errState
			}
			d.hashes = append(d.hashes, regBodyHash(v))
		case bytes.Equal(k, []byte("M")):
		// Already read above, with the database exclusively locked.
		case bytes.Equal(k, regKey('P', len(pool))) && len(pool) < 32:
			pool = append(pool, bytes.Clone(v))
		case v2 && (len(k) == 37 && k[0] == 'c' || len(k) == 41 && k[0] == 'u'):
			if len(d.rows) >= regMaxRows || len(v) > 10013 {
				return nil, errState
			}
			row := bytes.Clone(v)
			if d.fast && c.loadCoin(k, row) != nil {
				return nil, errState
			}
			d.rows[string(k)] = row
		default:
			return nil, errState
		}
	}
	if it.Error() != nil {
		return nil, errState
	}
	if d.fast && len(c.blocks) > 0 {
		c.coins.DIP360RestoredHeight(int64(len(c.blocks)))
	}
	if v2 {
		rebuilt, err := c.rows()
		if err != nil || !maps.EqualFunc(rebuilt, d.rows, bytes.Equal) {
			return nil, errState
		}
	}
	for _, raw := range pool {
		if c.admit(raw) != nil {
			return nil, errState
		}
	}
	d.epoch = binary.LittleEndian.Uint64(meta[:])
	d.seal = regSeal(c, d.hashes, d.epoch)
	if v2 {
		d.seal = d.rows.seal(d.seal)
	}
	if d.epoch == 0 || subtle.ConstantTimeCompare(meta[8:], d.seal[:]) != 1 {
		return nil, errState
	}
	if err = d.finishFloor(floor); err != nil {
		return nil, err
	}
	c.prefix = len(c.blocks)
	clear(c.dirty)
	d.blocks = slices.Clone(c.blocks)
	d.pool = slices.Clone(c.ordered)
	return c, nil
}

func (d *regDB) finishFloor(floor []byte) error {
	if len(floor) != 32 && len(floor) != 64 {
		return errRollback
	}
	if subtle.ConstantTimeCompare(floor[:32], d.seal[:])|subtle.ConstantTimeCompare(floor[len(floor)-32:], d.seal[:]) != 1 {
		return errRollback
	}
	// A crash between prepare and finalize can leave either complete batch.
	if len(floor) == 64 {
		if err := writeFloor(d.dir, d.seal[:]); err != nil {
			return err
		}
	}
	return nil
}

func (d *regDB) commit(c *regChain) error {
	if d.fault != nil {
		return errState
	}
	if d.epoch == ^uint64(0) {
		return errState
	}
	if d.epoch > 0 {
		floor, err := readFloor()
		if err != nil || subtle.ConstantTimeCompare(d.seal[:], floor) != 1 {
			return errRollback
		}
	}
	batch := d.writes()
	defer batch.Close()
	if c.staged != nil {
		return d.publish(c, batch)
	}
	if len(c.blocks) >= indexSpan {
		return d.commitIndex(c, batch)
	}
	same := 0
	for same < len(d.blocks) && same < len(c.blocks) && d.blocks[same] == c.blocks[same] {
		same++
	}
	hashes := slices.Clone(d.hashes[:same])
	for i := same; i < len(c.blocks); i++ {
		raw, err := wire.SerializeBlock(c.blocks[i])
		if err != nil {
			return err
		}
		if err = batch.Set(regKey('B', i), raw, nil); err != nil {
			return err
		}
		hashes = append(hashes, regBodyHash(raw))
	}
	// A winning branch always has more blocks at this fixed target.
	if len(c.blocks) < len(d.blocks) {
		return errState
	}
	if err := d.updatePool(batch, c); err != nil {
		return err
	}
	rows, err := c.rows()
	if err != nil {
		return err
	}
	if err = rows.delta(batch, d.rows); err != nil {
		return err
	}
	seal := rows.seal(regSeal(c, hashes, d.epoch+1))
	meta := binary.LittleEndian.AppendUint64([]byte{2}, d.epoch+1)
	if err = d.flush(batch, append(meta, seal[:]...), seal); err != nil {
		return err
	}
	c.prefix = len(c.blocks)
	clear(c.dirty)
	d.rows = rows
	d.written = len(c.blocks) - same
	d.hashes = hashes
	d.blocks = slices.Clone(c.blocks)
	d.pool = slices.Clone(c.ordered)
	return nil
}

func (d *regDB) updatePool(batch *regWrites, c *regChain) error {
	for i, raw := range c.ordered {
		if i < len(d.pool) && bytes.Equal(raw, d.pool[i]) {
			continue
		}
		if err := batch.Set(regKey('P', i), raw, nil); err != nil {
			return err
		}
	}
	for i := len(c.ordered); i < len(d.pool); i++ {
		if err := batch.Delete(regKey('P', i), nil); err != nil {
			return err
		}
	}
	return nil
}
func (d *regDB) flush(batch *regWrites, meta []byte, seal [32]byte) error {
	if err := batch.Set([]byte("M"), meta, nil); err != nil {
		return err
	}
	if err := writeFloor(d.dir, append(d.seal[:], seal[:]...)); err != nil {
		return err
	}
	if err := batch.Commit(pebble.Sync); err != nil {
		return err
	}
	if err := writeFloor(d.dir, seal[:]); err != nil {
		return err
	}
	d.epoch++
	d.seal = seal
	return nil
}
