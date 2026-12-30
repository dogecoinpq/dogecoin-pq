//go:build dip360regtest

package node

import (
	"bytes"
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
	self := tx.TxHash()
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
		if s.knownParent(in.PrevHash) || in.PrevHash == self {
			return nil
		}
		if !unknown[in.PrevHash] {
			parents = append(parents, parent)
			unknown[in.PrevHash] = true
		}
	}
	if len(parents) == 0 || consensus.CheckTransaction(&base, true) != nil {
		return nil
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
	tx, _ := wire.DeserializeTx(raw) // missing already validated the envelope
	if prior, ok := s.orphans.GetRaw(mempool.TxIDDisplayHex(tx.TxHash())); ok {
		if !bytes.Equal(prior, raw) {
			return errors.New("orphan witness conflict")
		}
		return nil
	}
	if s.orphans.Count() >= s.orphans.MaxEntries() {
		return errors.New("orphan limit")
	}
	// Index all parents. A reorg can make a previously known input
	// missing while this transaction is still waiting for another one.
	parents = parents[:0]
	for _, in := range tx.Vin {
		parents = append(parents, mempool.TxIDDisplayHex(in.PrevHash))
	}
	_, err = s.orphans.Add(raw, parents, "loopback")
	return err
}

// Bounded, deterministic fixed point for reverse-ordered descendants.
// The queue is volatile: only fully revalidated transactions reach disk.
func (s *regSession) promote() {
	s.orphans.PruneExpired()
	// Recheck conflicts once after each mutation. Subsequent waves
	// revisit descendants and siblings sharing a newly spent parent.
	ids := s.orphans.SnapshotIDs(0)
	for len(ids) > 0 {
		slices.Sort(ids)
		var next []string
		for _, id := range slices.Compact(ids) {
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
				// A multi-input sibling may still lack a different parent.
				// Recheck it now so that a newly spent input evicts it.
				tx, _ := wire.DeserializeTx(raw) // successfully admitted above
				affected := []string{id}
				for _, in := range tx.Vin {
					affected = append(affected, mempool.TxIDDisplayHex(in.PrevHash))
				}
				for _, parent := range affected {
					for _, child := range s.orphans.ChildrenOf(parent) {
						if tx, err := wire.DeserializeTx(child); err == nil {
							next = append(next, mempool.TxIDDisplayHex(tx.TxHash()))
						}
					}
				}
			}
		}
		ids = next
	}
}
