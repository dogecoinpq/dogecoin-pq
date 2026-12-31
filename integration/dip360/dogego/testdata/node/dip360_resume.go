//go:build dip360regtest

package node

import (
	"bytes"
	"crypto/sha256"
	"crypto/subtle"
	"slices"
	"sync"

	"dogego/wire"
)

// R rows protect against accidental cache damage. They confer no trust.
// All restored bodies must match newly fetched headers, pass canonical
// parsing, proof, witness and script checks and rebuild their coin view.
func resumeHash(seal [32]byte, start int, ids, hashes [][32]byte) [32]byte {
	h := sha256.New()
	h.Write([]byte("dogecoin-pq:dip360-regtest-window:v1\x00"))
	h.Write(seal[:])
	h.Write(regKey('R', start))
	for i, id := range ids {
		h.Write(id[:])
		h.Write(hashes[i][:])
	}
	return [32]byte(h.Sum(nil))
}

func (st *regStream) cached(seal [32]byte, start int, ids [][32]byte) []*wire.ParsedBlock {
	view := &regDB{db: st.rows.stage, index: st.idx}
	want, err := view.get(regKey('R', start), 32)
	if err != nil || len(want) != 32 {
		return nil
	}
	bodies := make([]*wire.ParsedBlock, len(ids))
	hashes := make([][32]byte, len(ids))
	for i, id := range ids {
		raw, err := view.get(regKey('B', start+i), regMaxBlock)
		if err != nil {
			return nil
		}
		b, err := wire.ParseBlock(raw)
		if err != nil || wire.ValidateParsedBlock(b, id) != nil {
			return nil
		}
		enc, err := wire.SerializeBlock(b)
		if err != nil || !bytes.Equal(enc, raw) {
			return nil
		}
		hashes[i] = regBodyHash(raw)
		bodies[i] = b
	}
	got := resumeHash(seal, start, ids, hashes)
	if subtle.ConstantTimeCompare(got[:], want) != 1 {
		return nil
	}
	return bodies
}

// Only the proof worker creates a result. The owner still performs every
// contextual check and all state transitions, in chain order.
type blockWork struct {
	b      *wire.ParsedBlock
	height int
	err    error
}

func checkWork(b *wire.ParsedBlock, height int) blockWork {
	return blockWork{b, height, regProof(b, height)}
}
func windowWork(blocks []*wire.ParsedBlock, first int) []blockWork {
	work := make([]blockWork, len(blocks))
	var wg sync.WaitGroup
	for start := 0; start < 2; start++ {
		wg.Add(1)
		go func(offset int) {
			defer wg.Done()
			for i := offset; i < len(blocks); i += 2 {
				work[i] = checkWork(blocks[i], first+i)
			}
		}(start)
	}
	wg.Wait()
	return work
}

// Keep at most one unpublished candidate across commands in this process.
// This state is never deserialized. After a crash all cached bodies must
// pass full validation, including their parent-dependent checks.
type streamProgress struct {
	stream *regStream
	chain  *regChain
	seal   [32]byte
	fork   int
}

func (p *streamProgress) matches(d *regDB, plan *regPlan) bool {
	if p == nil || p.fork != plan.fork || p.stream.idx.height != plan.fork+len(plan.ids) ||
		p.stream.idx.alt == d.alt() || d.fault != nil || subtle.ConstantTimeCompare(p.seal[:], d.seal[:]) != 1 {
		return false
	}
	n := len(p.chain.blocks) - p.fork
	return n > 0 && n%indexSpan == 0 && n < len(plan.ids) && slices.Equal(p.chain.ids[p.fork+1:], plan.ids[:n])
}
