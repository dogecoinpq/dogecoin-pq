//go:build dip360regtest

package node

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"slices"

	"dogego/consensus"
	"dogego/store"
	"github.com/cockroachdb/pebble"
)

const regMaxRows = 1 << 18

type regRows map[string][]byte

func (c *regChain) rows() (regRows, error) {
	rows := make(regRows)
	err := c.coins.DIP360Coins(func(k, v []byte) bool {
		rows[string(k)] = v
		return len(rows) <= regMaxRows
	})
	if err != nil || len(rows) > regMaxRows || len(rows) != c.coins.Count() {
		return nil, errState
	}
	for i, undo := range c.undo {
		for k, e := range undo {
			if len(rows) >= regMaxRows {
				return nil, errState
			}
			rows[string(append(regKey('u', i+1), k[:]...))] = store.DIP360CoinValue(e)
		}
	}
	return rows, nil
}

func (c *regChain) loadCoin(k, v []byte) error {
	e, ok := store.DIP360DecodeCoin(v)
	if !ok || e.Value < 0 || e.Value > consensus.MaxMoney || e.Height < 1 || e.Height > int64(len(c.blocks)) {
		return errState
	}
	switch {
	case len(k) == 37 && k[0] == 'c':
		c.coins.RestoreMissingOutpoint([32]byte(k[1:33]), binary.LittleEndian.Uint32(k[33:]), e)
	case len(k) == 41 && k[0] == 'u':
		h := int64(binary.BigEndian.Uint32(k[1:5]))
		if h <= e.Height || h > int64(len(c.undo)) {
			return errState
		}
		c.undo[h-1][[36]byte(k[5:])] = e
	default:
		return errState
	}
	return nil
}

func (rows regRows) seal(base [32]byte) [32]byte {
	keys := make([]string, 0, len(rows))
	for k := range rows {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	h := sha256.New()
	h.Write([]byte("dogecoin-pq:dip360-regtest-db:v2\x00"))
	h.Write(base[:])
	for _, k := range keys {
		h.Write(binary.LittleEndian.AppendUint32(nil, uint32(len(k))))
		h.Write([]byte(k))
		h.Write(binary.LittleEndian.AppendUint32(nil, uint32(len(rows[k]))))
		h.Write(rows[k])
	}
	return [32]byte(h.Sum(nil))
}

func (rows regRows) delta(batch *pebble.Batch, old regRows) error {
	for k, v := range rows {
		if bytes.Equal(v, old[k]) {
			continue
		}
		if err := batch.Set([]byte(k), v, nil); err != nil {
			return err
		}
	}
	for k := range old {
		if _, ok := rows[k]; !ok {
			if err := batch.Delete([]byte(k), nil); err != nil {
				return err
			}
		}
	}
	return nil
}
