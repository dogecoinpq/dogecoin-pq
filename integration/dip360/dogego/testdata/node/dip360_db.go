//go:build dip360regtest

package node

import (
	"bytes"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"slices"
	"syscall"

	"dogego/wire"
	"github.com/cockroachdb/pebble"
)

const regDBPath = "dip360.pebble"
const regFloor = "dip360.floor"

var errRollback = errors.New("Regtest checkpoint does not match independent receipt")

// Keep only immutable references and per-row digests from the last commit.
// Per-height block bodies and ordered pool rows are updated in one sync batch.
type regDB struct {
	db      *pebble.DB
	dir     *os.File
	blocks  []*wire.ParsedBlock
	hashes  [][32]byte
	pool    [][]byte
	epoch   uint64
	seal    [32]byte
	written int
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
	info, err := os.Lstat(regDBPath)
	fresh := errors.Is(err, os.ErrNotExist)
	if !fresh && (err != nil || !info.IsDir() || info.Mode().Perm()&0077 != 0) {
		return nil, nil, errState
	}
	floor, err := readFloor()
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
	d := &regDB{db: db, dir: dir}
	if fresh {
		err = d.commit(c)
	} else {
		c, err = d.restore(floor, expected)
	}
	if err != nil {
		db.Close()
		return nil, nil, err
	}
	return d, c, nil
}

func (d *regDB) restore(floor []byte, expected string) (*regChain, error) {
	it, err := d.db.NewIter(nil)
	if err != nil {
		return nil, err
	}
	defer it.Close()
	c := newRegChain()
	var meta []byte
	total := 0
	for valid := it.First(); valid; valid = it.Next() {
		k, v := it.Key(), it.Value()
		total += len(v)
		if len(v) == 0 || len(v) > regMaxBlock || total > regStateMax+32*regMaxBlock+40 {
			return nil, errState
		}
		switch {
		case bytes.Equal(k, regKey('B', len(c.blocks))):
			b, err := wire.ParseBlock(bytes.Clone(v))
			if err != nil {
				return nil, errState
			}
			raw, err := wire.SerializeBlock(b)
			if err != nil || !bytes.Equal(raw, v) || c.connect(b) != nil {
				return nil, errState
			}
			d.hashes = append(d.hashes, regBodyHash(v))
		case bytes.Equal(k, []byte("M")) && len(v) == 40:
			meta = bytes.Clone(v)
		case bytes.Equal(k, regKey('P', len(c.ordered))):
			if c.admit(bytes.Clone(v)) != nil {
				return nil, errState
			}
		default:
			return nil, errState
		}
	}
	if it.Error() != nil || len(meta) != 40 {
		return nil, errState
	}
	d.epoch = binary.LittleEndian.Uint64(meta)
	d.seal = regSeal(c, d.hashes, d.epoch)
	if d.epoch == 0 || subtle.ConstantTimeCompare(meta[8:], d.seal[:]) != 1 {
		return nil, errState
	}
	if expected != "" {
		if len(expected) != 64 {
			return nil, errRollback
		}
		var want [32]byte
		n, err := hex.Decode(want[:], []byte(expected))
		if err != nil || n != 32 || subtle.ConstantTimeCompare(want[:], d.seal[:]) != 1 {
			return nil, errRollback
		}
	}
	if len(floor) != 32 && len(floor) != 64 {
		return nil, errRollback
	}
	if subtle.ConstantTimeCompare(floor[:32], d.seal[:])|subtle.ConstantTimeCompare(floor[len(floor)-32:], d.seal[:]) != 1 {
		return nil, errRollback
	}
	// A crash between prepare and finalize can leave either complete batch.
	if len(floor) == 64 {
		if err = writeFloor(d.dir, d.seal[:]); err != nil {
			return nil, err
		}
	}
	d.blocks = slices.Clone(c.blocks)
	d.pool = slices.Clone(c.ordered)
	return c, nil
}

func (d *regDB) commit(c *regChain) error {
	if d.epoch == ^uint64(0) {
		return errState
	}
	if d.epoch > 0 {
		floor, err := readFloor()
		if err != nil || subtle.ConstantTimeCompare(d.seal[:], floor) != 1 {
			return errRollback
		}
	}
	batch := d.db.NewBatch()
	defer batch.Close()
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
	seal := regSeal(c, hashes, d.epoch+1)
	meta := binary.LittleEndian.AppendUint64(nil, d.epoch+1)
	if err := batch.Set([]byte("M"), append(meta, seal[:]...), nil); err != nil {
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
	d.written = len(c.blocks) - same
	d.hashes = hashes
	d.blocks = slices.Clone(c.blocks)
	d.pool = slices.Clone(c.ordered)
	return nil
}
