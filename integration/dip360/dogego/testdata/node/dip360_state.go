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
	"syscall"

	"dogego/wire"
)

// One bounded checkpoint contains canonical blocks and admitted transactions.
// Rebuild the coins and undo records locally. Never trust a serialized coin.
// The checksum detects torn writes, not malicious rollback of an entire file.
const regStateFile = "dip360-regtest.state"
const regStateDomain = "dogecoin-pq:dip360-regtest-state:v1\x00"
const regStateMax = 16 << 20

var errState = errors.New("invalid Regtest checkpoint")

func (c *regChain) snapshot() ([]byte, error) {
	if c.disk {
		return nil, errState
	} // legacy snapshots require a complete in-memory view
	data := append([]byte(regStateDomain), regMagic[:]...)
	data = append(data, c.ids[0][:]...)
	tip := c.ids[len(c.ids)-1]
	digest, err := hex.DecodeString(c.coins.SerializedHashLE(tip))
	if err != nil || len(digest) != 32 {
		return nil, errState
	}
	data = append(data, tip[:]...)
	data = append(data, digest...)
	le := binary.LittleEndian
	data = le.AppendUint32(data, uint32(len(c.blocks)))
	data = le.AppendUint32(data, uint32(len(c.ordered)))
	add := func(raw []byte) error {
		if len(raw) == 0 || len(raw) > regMaxBlock || len(data)+4+len(raw)+32 > regStateMax {
			return errState
		}
		data = le.AppendUint32(data, uint32(len(raw)))
		data = append(data, raw...)
		return nil
	}
	for i := range c.blocks {
		if err := c.hydrate(i); err != nil {
			return nil, err
		}
		raw, err := wire.SerializeBlock(c.blocks[i])
		if err != nil {
			return nil, err
		}
		if err = add(raw); err != nil {
			return nil, err
		}
	}
	for _, raw := range c.ordered {
		if err := add(raw); err != nil {
			return nil, err
		}
	}
	sum := sha256.Sum256(data)
	return append(data, sum[:]...), nil
}

func regRestore(data []byte) (*regChain, error) {
	if len(data) < len(regStateDomain)+4+96+8+32 || len(data) > regStateMax {
		return nil, errState
	}
	payload := data[:len(data)-32]
	sum := sha256.Sum256(payload)
	if subtle.ConstantTimeCompare(sum[:], data[len(payload):]) != 1 {
		return nil, errState
	}
	c := newRegChain()
	prefix := append([]byte(regStateDomain), regMagic[:]...)
	prefix = append(prefix, c.ids[0][:]...)
	if !bytes.HasPrefix(payload, prefix) {
		return nil, errState
	}
	p := payload[len(prefix):]
	tip, digest := p[:32], p[32:64]
	le := binary.LittleEndian
	height, count := le.Uint32(p[64:]), le.Uint32(p[68:])
	if height > 256 || count > 32 {
		return nil, errState
	}
	p = p[72:]
	for i := uint32(0); i < height+count; i++ {
		if len(p) < 4 {
			return nil, errState
		}
		n := le.Uint32(p)
		p = p[4:]
		if n == 0 || n > regMaxBlock || int(n) > len(p) {
			return nil, errState
		}
		raw := p[:n:n]
		p = p[n:]
		if i >= height {
			if err := c.admit(raw); err != nil {
				return nil, errState
			}
			continue
		}
		b, err := wire.ParseBlock(raw)
		if err != nil {
			return nil, errState
		}
		enc, err := wire.SerializeBlock(b)
		if err != nil || !bytes.Equal(enc, raw) || c.connect(b) != nil {
			return nil, errState
		}
	}
	best := c.ids[height]
	actual, err := hex.DecodeString(c.coins.SerializedHashLE(best))
	if err != nil || len(p) != 0 || subtle.ConstantTimeCompare(best[:], tip) != 1 || subtle.ConstantTimeCompare(actual, digest) != 1 {
		return nil, errState
	}
	return c, nil
}

func regLoad() (*regChain, error) {
	f, err := os.OpenFile(regStateFile, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if errors.Is(err, os.ErrNotExist) {
		return newRegChain(), nil
	}
	if err != nil {
		return nil, err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm()&0077 != 0 || info.Size() > regStateMax {
		return nil, errState
	}
	raw, err := io.ReadAll(io.LimitReader(f, regStateMax+1))
	if err != nil {
		return nil, err
	}
	return regRestore(raw)
}

// A failed write stops the session without acknowledging the mutation.
// Only the final filename is authoritative, including after a hard kill.
func writeFloor(dir *os.File, data []byte) error {
	return installFloor(dir, data, false)
}

func installFloor(dir *os.File, data []byte, exclusive bool) error {
	f, err := os.CreateTemp(".", ".dip360-floor-*")
	if err != nil {
		return err
	}
	name := f.Name()
	defer func() {
		if name != "" {
			_ = os.Remove(name)
		}
	}()
	_, err = f.Write(data)
	if err == nil {
		err = f.Sync()
	}
	closeErr := f.Close()
	if err != nil {
		return err
	}
	if closeErr != nil {
		return closeErr
	}
	if exclusive {
		if err = os.Link(name, regFloor); err != nil {
			return err
		}
		if err = os.Remove(name); err != nil {
			return err
		}
	} else if err = os.Rename(name, regFloor); err != nil {
		return err
	}
	name = ""
	return dir.Sync()
}
