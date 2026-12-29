//go:build dip360regtest

package node

import (
	"errors"
	"slices"

	"dogego/consensus"
	"dogego/mempool"
	"dogego/wire"
	"github.com/cloudflare/circl/sign/mldsa/mldsa44"
	"github.com/cloudflare/circl/sign/mldsa/mldsa87"
)

// Only unknown parents qualify. Spent, immature, conflicting and malformed
// inputs must not occupy the queue. Membership never authorizes a spend.
func (s *regSession) missing(raw []byte) []string {
	tx, err := wire.DeserializeTx(raw)
	if err != nil || tx.Version != 2 || tx.LockTime != 0 || !tx.HasWitness() || len(tx.Vin) > 8 {
		return nil
	}
	if _, err := regUnits([]*wire.Tx{tx}); err != nil {
		return nil
	}
	base := *tx
	base.Vin = slices.Clone(tx.Vin)
	var parents []string
	unknown := make(map[[32]byte]bool)
	for i, in := range tx.Vin {
		w := in.Witness
		pk, sig := mldsa44.PublicKeySize, mldsa44.SignatureSize
		if w[2][0] == 2 {
			pk, sig = mldsa87.PublicKeySize, mldsa87.SignatureSize
		}
		if len(w[0]) != sig+1 || w[0][sig] != 1 || len(w[1]) != pk || len(in.Script) != 0 || in.Sequence != 0xffffffff || consensus.IsNullOutpoint(&in) {
			return nil
		}
		base.Vin[i].Witness = nil
		parent := mempool.TxIDDisplayHex(in.PrevHash)
		if s.pool.SpendsOutpoint(parent, in.PrevIdx) {
			return nil
		}
		if _, ok := s.pending[regPoint(in)]; ok {
			continue
		}
		if s.pool.ContainsTxID(parent) {
			return nil
		}
		if coin, ok := s.coins.LookupOutpoint(in.PrevHash, in.PrevIdx); ok {
			if coin.Coinbase && int64(len(s.ids))-coin.Height < 60 {
				return nil
			}
			continue
		}
		if !unknown[in.PrevHash] {
			parents = append(parents, parent)
			unknown[in.PrevHash] = true
		}
	}
	if len(parents) == 0 || consensus.CheckTransaction(&base, true) != nil {
		return nil
	}
	for _, block := range s.blocks {
		for _, known := range block.Txs {
			if unknown[known.TxHash()] {
				return nil
			}
		}
	}
	return parents
}

func (s *regSession) offer(raw []byte) error {
	s.orphans.PruneExpired()
	err := s.admit(raw)
	if !errors.Is(err, errRegInput) {
		return err
	}
	parents := s.missing(raw)
	if len(parents) == 0 {
		return err
	}
	if s.orphans.Count() >= s.orphans.MaxEntries() {
		return errors.New("orphan limit")
	}
	_, err = s.orphans.Add(raw, parents, "loopback")
	return err
}

// Bounded, deterministic fixed point for reverse-ordered descendants.
// The queue is volatile: only fully revalidated transactions reach disk.
func (s *regSession) promote() {
	s.orphans.PruneExpired()
	for {
		ids := s.orphans.SnapshotIDs(0)
		slices.Sort(ids)
		advanced := false
		for _, id := range ids {
			raw, ok := s.orphans.GetRaw(id)
			if !ok {
				continue
			}
			err := s.admit(raw)
			if errors.Is(err, errRegInput) && len(s.missing(raw)) != 0 {
				continue
			}
			s.orphans.Remove(id)
			if err == nil {
				advanced = true
			}
		}
		if !advanced {
			return
		}
	}
}
