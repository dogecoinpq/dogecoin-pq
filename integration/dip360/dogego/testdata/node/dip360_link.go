//go:build dip360regtest

package node

import (
	"bufio"
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"slices"
	"strconv"
	"syscall"
	"time"

	"dogego/mempool"
	"dogego/pow"
	"dogego/wire"
)

// Only the stdin controller can choose a port. No host, RPC, data path,
// coins, block hashes, network selector or peer discovery in the interface.
type regCommand struct {
	Op    string
	Port  uint16
	Ports []uint16
	Raw   []byte
	ID    string
}

type regReply struct {
	Epoch                                                                    uint64
	Receipt                                                                  string
	Written, Orphans, Polls, Failures, AutoBlocks, AutoDetached, AutoWritten int
	Height, Outputs, Detached, LastTxs, Downloaded                           int
	Tip, Work, UTXO, Candidate                                               string
	Pool                                                                     []string
	Received                                                                 []byte
	Error                                                                    string
}

type regSession struct {
	orphans                                                *mempool.OrphanPool
	peers                                                  []uint16
	polls, failures, autoBlocks, autoDetached, autoWritten int
	*regChain
	link       *MsgWriter
	candidate  [32]byte
	downloaded int
	sideFork   int
	side       []*wire.ParsedBlock // at most one validated equal-work suffix, memory only
}

func (s *regSession) close() {
	if s.link != nil {
		s.link.Conn().Close()
		s.link = nil
	}
}

func (s *regSession) read(cmd string) ([]byte, error) {
	for i := 0; i < 128; i++ {
		kind, raw, err := s.link.ReadMessage()
		if err != nil {
			return nil, fmt.Errorf("waiting for %s: %w", cmd, err)
		}
		if kind == cmd {
			return raw, nil
		}
		switch kind {
		case "ping":
			if err := s.link.Write("pong", raw); err != nil {
				return nil, err
			}
		case "reject", "notfound", "version", "verack":
			return nil, fmt.Errorf("unexpected %s waiting for %s", kind, cmd)
		}
	}
	return nil, errors.New("message count")
}

func (s *regSession) open(port uint16) error {
	s.close()
	if port == 0 {
		return errors.New("port")
	}
	conn, err := net.DialTimeout("tcp4", "127.0.0.1:"+strconv.Itoa(int(port)), 3*time.Second)
	if err != nil {
		return err
	}
	s.link = NewMsgWriter(conn, regMagic)
	if err := conn.SetReadDeadline(time.Now().Add(90 * time.Second)); err != nil {
		return err
	}
	const profile = 1<<25 | 8
	v := wire.BuildVersionPayload(70015, profile, net.IPv4(127, 0, 0, 1), port, uint64(time.Now().UnixNano()), "/DIP360Chain:0.1/", int32(len(s.blocks)), true)
	if err := s.link.Write("version", v); err != nil {
		return err
	}
	raw, err := s.read("version")
	if err != nil {
		return err
	}
	remote, err := wire.ParseVersionPayload(raw)
	if err != nil || remote.ProtocolVersion < 70015 || remote.Services&(7<<24|8) != profile {
		return errors.New("peer profile")
	}
	if err := s.link.Write("verack", nil); err != nil {
		return err
	}
	ack, err := s.read("verack")
	if err != nil || len(ack) != 0 {
		return errors.New("verack")
	}
	return nil
}

func (s *regSession) inv(cmd string, kind uint32, id [32]byte) error {
	data, err := wire.EncodeInvPayload([]wire.InvEntry{{Type: kind, Hash: id}})
	if err != nil {
		return err
	}
	return s.link.Write(cmd, data)
}

// Keep recent tips dense, then step back exponentially through genesis.
// Core disconnects peers with more than 101 locator entries.
func regLocator(ids [][32]byte) [][32]byte {
	var locator [][32]byte
	for i, step := len(ids)-1, 1; ; i = max(0, i-step) {
		locator = append(locator, ids[i])
		if i == 0 {
			return locator
		}
		if len(locator) >= 10 {
			step *= 2
		}
	}
}

func (s *regSession) download() (int, error) {
	locator := regLocator(s.ids)
	data, err := wire.EncodeGetHeaders(70015, locator, [32]byte{})
	if err != nil {
		return 0, err
	}
	if err = s.link.Write("getheaders", data); err != nil {
		return 0, err
	}
	raw, err := s.read("headers")
	if err != nil {
		return 0, err
	}
	headers, err := wire.DecodeHeadersPayload(raw)
	if err != nil {
		return 0, err
	}
	s.candidate = s.ids[len(s.ids)-1]
	if len(headers) == 0 {
		return 0, nil
	}
	prev := [32]byte(headers[0].Header80[4:36])
	fork := slices.Index(s.ids, prev)
	if fork < 0 || fork+len(headers) > regMaxHeight {
		return 0, errors.New("unknown or excessive branch")
	}
	// The fixed-target profile fits in one header response. A shorter
	// suffix cannot win. Never download the old tip again on the next poll.
	if fork+len(headers) < len(s.blocks) {
		return 0, nil
	}
	branch := make([]*wire.ParsedBlock, 0, len(headers))
	size := s.sizes[fork]
	for _, h := range headers {
		if prev != [32]byte(h.Header80[4:36]) {
			return 0, errors.New("disconnected headers")
		}
		id := pow.BlockHashLE(h.Header80)
		// Sparse locators can start below the actual fork. Do not request
		// any block we already validated along the common prefix.
		if len(branch) == 0 && fork+1 < len(s.ids) && id == s.ids[fork+1] {
			prev = id
			fork++
			size = s.sizes[fork]
			continue
		}
		// Reuse matching bodies if the peer extends the last tie. They
		// pass through the same staged validation as fresh downloads.
		j := fork + len(branch) - s.sideFork
		if j >= 0 && j < len(s.side) && wire.VerifyBlockHeaderHash(s.side[j], id) == nil {
			body, err := wire.SerializeBlock(s.side[j])
			if err != nil || size+len(body) > regStateMax {
				return 0, errors.New("branch limit")
			}
			size += len(body)
			branch = append(branch, s.side[j])
			prev = id
			continue
		}
		if err := s.inv("getdata", wire.InvTypeWitnessBlock, id); err != nil {
			return 0, err
		}
		raw, err := s.read("block")
		if err != nil {
			return 0, err
		}
		size += len(raw)
		if size > regStateMax || len(raw) > regMaxBlock {
			return 0, errors.New("oversized block")
		}
		pb, err := wire.ParseBlock(raw)
		if err != nil {
			return 0, err
		}
		if err = wire.ValidateParsedBlock(pb, id); err != nil {
			return 0, err
		}
		enc, err := wire.SerializeBlock(pb)
		if err != nil || !bytes.Equal(enc, raw) {
			return 0, errors.New("block framing")
		}
		s.downloaded++
		branch = append(branch, pb)
		prev = id
	}
	s.candidate = prev
	if len(branch) == 0 {
		return 0, nil
	}
	tie := fork+len(branch) == len(s.blocks)
	detached, err := s.activate(fork, branch)
	if err == nil {
		s.side = nil
		if tie {
			s.sideFork, s.side = fork, branch
		}
	}
	return detached, err
}

func (s *regSession) receive() ([]byte, error) {
	for i := 0; i < 16; i++ {
		b, err := s.read("inv")
		if err != nil {
			return nil, err
		}
		entries, err := wire.DecodeInvPayload(b)
		if err != nil {
			return nil, err
		}
		for _, e := range entries {
			if e.Type != wire.InvTypeTx || s.pool.ContainsTxID(mempool.TxIDDisplayHex(e.Hash)) {
				continue
			}
			if err = s.inv("getdata", wire.InvTypeWitnessTx, e.Hash); err != nil {
				return nil, err
			}
			raw, err := s.read("tx")
			if err != nil {
				return nil, err
			}
			if len(raw) > regMaxBlock {
				return nil, errors.New("oversized tx")
			}
			tx, err := wire.DeserializeTx(raw)
			if err != nil || tx.TxHash() != e.Hash {
				return nil, errors.New("unexpected transaction")
			}
			if err = s.offer(raw); err != nil {
				return nil, err
			}
			return raw, nil
		}
	}
	return nil, errors.New("no new transaction")
}

func (s *regSession) announce(id string) error {
	raw, err := s.pool.GetRawByTxID(id)
	if err != nil {
		return err
	}
	tx, err := wire.DeserializeTx(raw)
	if err != nil {
		return err
	}
	if err = s.inv("inv", wire.InvTypeTx, tx.TxHash()); err != nil {
		return err
	}
	payload, err := s.read("getdata")
	if err != nil {
		return err
	}
	v, err := wire.DecodeInvPayload(payload)
	if err != nil || len(v) != 1 || v[0].Type != wire.InvTypeWitnessTx || v[0].Hash != tx.TxHash() {
		return errors.New("unexpected witness request")
	}
	return s.link.Write("tx", raw)
}

func (s *regSession) syncPort(port uint16, r *regReply) error {
	s.downloaded = 0
	if err := s.open(port); err != nil {
		s.close()
		return err
	}
	var err error
	r.Detached, err = s.download()
	if err != nil {
		s.close()
	}
	return err
}

func (s *regSession) do(q regCommand, r *regReply) error {
	s.downloaded = 0
	if q.Op == "status" {
		return nil
	}
	if q.Op == "unfollow" {
		s.peers = nil
		s.close()
		return nil
	}
	if len(s.peers) > 0 {
		return errors.New("stop automatic sync first")
	}
	if q.Op == "follow" {
		if len(q.Ports) < 2 || len(q.Ports) > 4 {
			return errors.New("peer count")
		}
		for i, p := range q.Ports {
			if p == 0 || slices.Contains(q.Ports[:i], p) {
				return errors.New("peer ports")
			}
		}
		s.close()
		s.peers = slices.Clone(q.Ports)
		s.polls, s.failures, s.autoBlocks, s.autoDetached, s.autoWritten = 0, 0, 0, 0, 0
		return nil
	}
	var err error
	if q.Op == "sync" {
		return s.syncPort(q.Port, r)
	}
	if s.link == nil {
		return errors.New("not connected")
	}
	// An inbound transaction announcement can be delayed by Core's
	// randomized relay schedule. MsgWriter already bounds each write.
	if err = s.link.Conn().SetReadDeadline(time.Now().Add(60 * time.Second)); err != nil {
		return err
	}
	switch q.Op {
	case "receive":
		r.Received, err = s.receive()
	case "offer":
		err = s.offer(q.Raw)
	case "admit":
		err = s.admit(q.Raw)
	case "announce":
		err = s.announce(q.ID)
	default:
		return errors.New("unknown operation")
	}
	return err
}

// RunDIP360Regtest drives the single-owner node loop until EOF. All state
// mutations are committed before a successful reply. The launcher supplies
// a dedicated private working directory shared only across its restarts.
func RunDIP360Regtest(in io.Reader, out io.Writer) error {
	dir, err := os.Open(".")
	if err != nil {
		return err
	}
	defer dir.Close()
	if info, err := dir.Stat(); err != nil || info.Mode().Perm()&0077 != 0 {
		return errors.New("private working directory required")
	}
	if err = syscall.Flock(int(dir.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		return err
	}
	db, chain, err := regOpen(dir, os.Getenv("DIP360_RECEIPT"))
	if err != nil {
		return err
	}
	defer db.db.Close()
	s := regSession{regChain: chain, orphans: mempool.NewOrphanPool(16)}
	defer s.close()
	// Only the reader goroutine handles the pipe. The owner serializes
	// every peer, pool, database and status transition.
	type request struct {
		q   regCommand
		err error
	}
	requests := make(chan request)
	done := make(chan struct{})
	defer close(done)
	go func() {
		defer close(requests)
		scan := bufio.NewScanner(in)
		scan.Buffer(nil, 512<<10)
		for scan.Scan() {
			var req request
			req.err = json.Unmarshal(scan.Bytes(), &req.q)
			select {
			case requests <- req:
			case <-done:
				return
			}
			if req.err != nil {
				return
			}
		}
		if err := scan.Err(); err != nil {
			select {
			case requests <- request{err: err}:
			case <-done:
			}
		}
	}()
	tick := time.NewTicker(time.Second)
	defer tick.Stop()
	enc := json.NewEncoder(out)
	for {
		var q regCommand
		var r regReply
		auto := false
		select {
		case req, ok := <-requests:
			if !ok {
				return nil
			}
			if req.err != nil {
				return req.err
			}
			q = req.q
		case <-tick.C:
			if len(s.peers) == 0 {
				continue
			}
			auto = true
			q = regCommand{Op: "sync", Port: s.peers[s.polls%len(s.peers)]}
			s.polls++
		}
		priorTip, count := s.ids[len(s.ids)-1], len(s.ordered)
		if auto {
			err = s.syncPort(q.Port, &r)
			s.close()
		} else {
			err = s.do(q, &r)
		}
		if err != nil {
			r.Error = err.Error()
			if auto {
				s.failures++
			}
		} else if priorTip != s.ids[len(s.ids)-1] || count != len(s.ordered) {
			s.promote()
			if err = db.commit(s.regChain); err != nil {
				return err
			}
			r.Written = db.written
		}
		if auto {
			s.autoWritten += r.Written
			s.autoBlocks += s.downloaded
			s.autoDetached += r.Detached
			continue
		}
		r.Epoch, r.Receipt = db.epoch, hex.EncodeToString(db.seal[:])
		r.Orphans = s.orphans.Count()
		r.AutoWritten = s.autoWritten
		r.Polls, r.Failures, r.AutoBlocks, r.AutoDetached = s.polls, s.failures, s.autoBlocks, s.autoDetached
		r.Downloaded = s.downloaded
		r.Height = len(s.blocks)
		if r.Height > 0 {
			r.LastTxs = len(s.blocks[r.Height-1].Txs)
		}
		r.Candidate = mempool.TxIDDisplayHex(s.candidate)
		r.Tip = mempool.TxIDDisplayHex(s.ids[r.Height])
		r.Outputs = s.coins.Count()
		r.Work = pow.ChainworkHex(s.work)
		r.UTXO = s.coins.SerializedHashLE(s.ids[r.Height])
		ids, err := s.pool.RawMemPoolTxIDs()
		if err != nil {
			return err
		}
		r.Pool = ids
		if err = enc.Encode(r); err != nil {
			return err
		}
	}
}
