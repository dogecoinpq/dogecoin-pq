//go:build dip360regtest

package node

import (
	"bytes"
	"encoding/binary"
	"errors"
	"slices"
	"sync"
	"time"

	"dogego/pow"
	"dogego/wire"
)

const regPage = 2000
const regBatch = 16

type regPlan struct {
	port        uint16
	failed      bool
	peer        *regSession
	fork, pages int
	ids         [][32]byte
	sequence    [][32]byte // genesis followed by the received header IDs
	err         error
}

// Subsequent locators contain exactly the previous page tip. Never splice
// pages across a peer reorg, or decide work from a truncated first page.
func (p *regPlan) headers() error {
	s := p.peer
	r := regCursor{db: s.cold}
	var locator [][32]byte
	heights := make(map[[32]byte]int)
	for _, h := range regHeights(len(s.blocks)) {
		id, _, err := s.header(h, &r)
		if err != nil {
			return err
		}
		heights[id] = h
		locator = append(locator, id)
	}
	p.fork = len(s.blocks)
	p.sequence = [][32]byte{s.ids[0]}
	var prev [32]byte
	for {
		if err := s.link.Conn().SetReadDeadline(time.Now().Add(15 * time.Second)); err != nil {
			return err
		}
		data, err := wire.EncodeGetHeaders(70015, locator, [32]byte{})
		if err != nil {
			return err
		}
		if err = s.link.Write("getheaders", data); err != nil {
			return err
		}
		raw, err := s.read("headers")
		if err != nil {
			return err
		}
		headers, err := wire.DecodeHeadersPayload(raw)
		if err != nil {
			return err
		}
		if len(headers) == 0 {
			return nil
		}
		if p.pages == 0 {
			prev = [32]byte(headers[0].Header80[4:36])
			var ok bool
			p.fork, ok = heights[prev]
			if !ok {
				return errors.New("unknown fork")
			}
		}
		p.pages++
		if p.fork+len(p.ids)+len(headers) > regMaxHeight {
			return errors.New("excessive branch")
		}
		for _, h := range headers {
			if binary.LittleEndian.Uint32(h.Header80[72:76]) != regBits {
				return errors.New("unexpected header target")
			}
			if prev != [32]byte(h.Header80[4:36]) {
				return errors.New("disconnected headers")
			}
			prev = pow.BlockHashLE(h.Header80)
			if len(p.ids) == 0 && p.fork+1 < len(s.ids) {
				id, _, err := s.header(p.fork+1, &r)
				if err != nil {
					return err
				}
				if prev == id {
					p.fork++
					continue
				}
			}
			if s.advance > 0 && p.fork != len(s.blocks) {
				return errors.New("advance requires tip extension")
			}
			p.sequence = append(p.sequence, prev)
			p.ids = p.sequence[1:]
			if len(p.ids) == s.advance {
				return nil
			}
		}
		if len(headers) < regPage {
			return nil
		}
		locator = [][32]byte{prev}
	}
}

type regChunk struct {
	start  int
	blocks []*wire.ParsedBlock
	size   int
	err    error
}

func (s *regSession) fetch(ids [][32]byte, chunk *regChunk) error {
	if err := s.link.Conn().SetReadDeadline(time.Now().Add(15 * time.Second)); err != nil {
		return err
	}
	inv := make([]wire.InvEntry, len(ids))
	for i, id := range ids {
		inv[i] = wire.InvEntry{Type: wire.InvTypeWitnessBlock, Hash: id}
	}
	req, err := wire.EncodeInvPayload(inv)
	if err != nil {
		return err
	}
	if err = s.link.Write("getdata", req); err != nil {
		return err
	}
	for _, id := range ids {
		raw, err := s.read("block")
		if err != nil {
			return err
		}
		if len(raw) > regMaxBlock {
			return errors.New("oversized block")
		}
		pb, err := wire.ParseBlock(raw)
		if err != nil {
			return err
		}
		if err = wire.ValidateParsedBlock(pb, id); err != nil {
			return err
		}
		enc, err := wire.SerializeBlock(pb)
		if err != nil || !bytes.Equal(enc, raw) {
			return errors.New("block framing")
		}
		chunk.blocks = append(chunk.blocks, pb)
		chunk.size += len(raw)
	}
	return nil
}

// One outstanding batch per peer. Workers own their connections and
// results. Only the owner joins batches, validates spends and changes state.
func (s *regSession) applyPlans(plans []*regPlan) (int, error) {
	p := plans[0]
	fork, ids := p.fork, p.ids
	if len(ids) < streamThreshold || fork+len(ids) <= len(s.blocks) {
		s.progress = nil
	}
	s.candidate = s.ids[len(s.blocks)]
	if len(ids) == 0 || fork+len(ids) < len(s.blocks) {
		return 0, nil
	}
	s.candidate = ids[len(ids)-1]
	if s.limit > 0 && len(ids) < streamThreshold {
		return 0, errors.New("checkpoint requires a long branch")
	}
	if s.store != nil && (len(ids) >= streamThreshold || s.advance > 0 && fork == 0 && len(ids) >= diskHeight) {
		return s.stream(plans)
	}
	branch := make([]*wire.ParsedBlock, len(ids))
	_, size, err := s.header(fork, &regCursor{db: s.cold})
	if err != nil {
		return 0, err
	}
	for i, id := range ids {
		j := fork + i - s.sideFork
		if j >= 0 && j < len(s.side) && wire.VerifyBlockHeaderHash(s.side[j], id) == nil {
			body, err := wire.SerializeBlock(s.side[j])
			if err != nil || size+len(body) > regHistoryMax {
				return 0, errState
			}
			size += len(body)
			branch[i] = s.side[j]
		}
	}
	if err = s.fetchWindow(plans, ids, branch, size, nil); err != nil {
		return 0, err
	}
	tie := fork+len(branch) == len(s.blocks)
	if tie && fork == s.sideFork && slices.Equal(branch, s.side) {
		// The immutable validated tie is still relative to this active tip.
		return 0, nil
	}
	detached, err := s.activate(fork, branch)
	if err == nil {
		s.side = nil
		if tie {
			s.sideFork, s.side = fork, branch
		}
	}
	return detached, err
}

func (s *regSession) download() (int, error) {
	p := &regPlan{peer: s}
	if err := p.headers(); err != nil {
		return 0, err
	}
	s.pages = p.pages
	return s.applyPlans([]*regPlan{p})
}

// A failed transport backs off for at most four ticks. A recovered
// connection re-enters automatically. No new addresses are discovered.
type regRetry struct{ misses, after int }

func (s *regSession) mark(port uint16, failed bool) {
	if !failed {
		if s.retry[port].misses > 0 {
			s.recoveries++
		}
		delete(s.retry, port)
		return
	}
	r := s.retry[port]
	r.misses = min(r.misses+1, 3)
	r.after = s.round + 1 + (1 << (r.misses - 1))
	s.retry[port] = r
}

func (s *regSession) poll() (int, error) {
	s.downloaded = 0
	s.round++
	var plans []*regPlan
	var wg sync.WaitGroup
	for _, port := range s.peers {
		if s.retry[port].after > s.round {
			continue
		}
		p := &regPlan{port: port, peer: &regSession{regChain: s.regChain}}
		plans = append(plans, p)
		defer p.peer.close()
		wg.Add(1)
		go func(port uint16) {
			defer wg.Done()
			if p.err = p.peer.open(port); p.err == nil {
				p.err = p.headers()
			}
		}(port)
	}
	wg.Wait()
	var available []*regPlan
	for _, p := range plans {
		s.polls++
		if p.err != nil {
			s.failures++
			continue
		}
		s.pages = max(s.pages, p.pages)
		available = append(available, p)
	}
	detached, err := s.choose(available)
	for _, p := range plans {
		s.mark(p.port, p.err != nil || p.failed)
	}
	if len(plans) > 0 {
		s.updateOutage()
	}
	return detached, err
}

// A peer can be in backoff while another fails for the first time.
// Count each transition once, using the last result for every active port.
func (s *regSession) updateOutage() {
	for _, p := range s.peers {
		if s.retry[p].misses == 0 {
			s.offline = false
			return
		}
	}
	if !s.offline && len(s.peers) > 0 {
		s.outages++
		s.offline = true
	}
}

// A synchronized source has no suffix. At equal height it must not
// suppress a competing branch that still needs validation.
func (s *regSession) choose(available []*regPlan) (int, error) {
	slices.SortStableFunc(available, func(a, b *regPlan) int {
		if diff := b.fork + len(b.ids) - a.fork - len(a.ids); diff != 0 {
			return diff
		}
		return len(b.ids) - len(a.ids)
	})
	for len(available) > 0 {
		p := available[0]
		var group, rest []*regPlan
		for _, q := range available {
			if q.fork == p.fork && slices.Equal(p.ids, q.ids) {
				group = append(group, q)
			} else {
				rest = append(rest, q)
			}
		}
		before := s.failures
		detached, err := s.applyPlans(group)
		if err == nil {
			return detached, nil
		}
		if s.store != nil && s.store.fault != nil {
			return 0, s.store.fault
		}
		if s.failures-before < len(group) {
			s.failures++
		}
		available = rest
	}
	return 0, errors.New("no usable branch")
}

func (s *regSession) fetchWindow(plans []*regPlan, ids [][32]byte, branch []*wire.ParsedBlock, size int, sources []*regPlan) error {
	type span struct{ start, end int }
	batch := regBatch
	if sources != nil {
		batch = 64
	}
	var todo []span
	for i := 0; i < len(ids); {
		if branch[i] != nil {
			i++
			continue
		}
		end := i + 1
		for end < len(ids) && end < i+batch && branch[end] == nil {
			end++
		}
		todo = append(todo, span{i, end})
		i = end
	}
	for len(todo) > 0 {
		if len(plans) == 0 {
			return errors.New("no remaining body source")
		}
		n := min(len(todo), len(plans))
		s.requests += n
		chunks := make([]regChunk, n)
		var wg sync.WaitGroup
		for i := 0; i < n; i++ {
			start, end := todo[i].start, todo[i].end
			chunks[i].start = start
			wg.Add(1)
			go func(i int, part [][32]byte) {
				defer wg.Done()
				chunks[i].err = plans[i].peer.fetch(part, &chunks[i])
			}(i, ids[start:end])
		}
		wg.Wait()
		pending := todo[:n]
		todo = todo[n:]
		healthy := make([]*regPlan, 0, len(plans))
		successes := 0
		for i, source := range plans {
			if i < n {
				v := chunks[i]
				if v.err != nil {
					source.failed = true
					if len(plans) == 1 {
						return v.err
					}
					source.peer.close()
					s.failures++
					todo = append(todo, pending[i])
					continue
				}
				size += v.size
				if size > regHistoryMax {
					source.failed = true
					return errState
				}
				copy(branch[v.start:], v.blocks)
				if sources != nil {
					for j := range v.blocks {
						sources[v.start+j] = source
					}
				}
				// Count completed network batches even if a later stage fails.
				s.downloaded += len(v.blocks)
				successes++
			}
			healthy = append(healthy, source)
		}
		s.parallel = max(s.parallel, successes)
		plans = healthy
	}
	return nil
}
