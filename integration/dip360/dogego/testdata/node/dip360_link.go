//go:build dip360regtest

package node

import (
	"bufio"
	"context"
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
	Limit int
	Port  uint16
	Ports []uint16
	Raw   []byte
	ID    string
}

type regReply struct {
	Continued                                                                int
	Paused                                                                   bool
	Reused, Requests, PeakDirty, Drains                                      int
	Repaired                                                                 bool
	Window                                                                   int
	Outages, Recoveries                                                      int
	Disk                                                                     bool
	Resident, Buckets, Audited                                               int
	Auditing                                                                 bool
	AuditReceipt                                                             string
	Opened, Reads, CoinWrites, Switches                                      int
	Fast                                                                     bool
	Replayed, Pages, Parallel                                                int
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
	progress                                               *streamProgress
	continued, advance                                     int
	paused                                                 bool
	limit, reused, requests, peak, drains                  int
	store                                                  *regDB
	window                                                 int
	offline                                                bool
	outages, recoveries                                    int
	retry                                                  map[uint16]regRetry
	round                                                  int
	switches                                               int
	pages, parallel                                        int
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
	if err := conn.SetReadDeadline(time.Now().Add(15 * time.Second)); err != nil {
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
	for _, h := range regHeights(len(ids) - 1) {
		locator = append(locator, ids[h])
	}
	return locator
}
func regHeights(height int) []int {
	var locator []int
	for i, step := height, 1; ; i = max(0, i-step) {
		locator = append(locator, i)
		if i == 0 {
			return locator
		}
		if len(locator) >= 10 {
			step *= 2
		}
	}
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
	if len(s.peers) > 0 && q.Op != "peers" {
		return errors.New("stop automatic sync first")
	}
	if q.Op == "follow" || q.Op == "peers" {
		if q.Op == "peers" && len(s.peers) == 0 {
			return errors.New("not following")
		}
		if len(q.Ports) < 2 || len(q.Ports) > 4 {
			return errors.New("peer count")
		}
		for i, p := range q.Ports {
			if p == 0 || slices.Contains(q.Ports[:i], p) {
				return errors.New("peer ports")
			}
		}
		s.close()
		retained := make(map[uint16]regRetry)
		if q.Op == "peers" {
			for _, port := range q.Ports {
				retained[port] = s.retry[port]
			}
		}
		s.retry = retained
		s.peers = slices.Clone(q.Ports)
		if q.Op == "peers" {
			s.switches++
			return nil
		}
		s.offline = false
		s.outages, s.recoveries = 0, 0
		s.switches = 0
		s.pages, s.parallel = 0, 0
		s.polls, s.failures, s.autoBlocks, s.autoDetached, s.autoWritten = 0, 0, 0, 0, 0
		return nil
	}
	var err error
	if q.Op == "advance" {
		// Only an explicit one-peer request can publish a prefix. Once
		// bootstrapped, use bounded delta commits against the active index.
		if s.store == nil || q.Limit < 1 || q.Limit > regMaxHeight || len(s.blocks) != 0 && q.Limit > diskHeight {
			return errors.New("advance size")
		}
		s.advance = q.Limit
		defer func() { s.advance = 0 }()
		return s.syncPort(q.Port, r)
	}
	if q.Op == "checkpoint" {
		if q.Limit < indexSpan || q.Limit > 65536 || q.Limit%indexSpan != 0 {
			return errors.New("checkpoint size")
		}
		s.limit = q.Limit
		defer func() { s.limit = 0 }()
		return s.syncPort(q.Port, r)
	}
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
	mode := os.Getenv("DIP360_REPAIR_COINS")
	restore := os.Getenv("DIP360_RESTORE_FLOOR")
	if mode != "" && mode != "1" || restore != "" && restore != "1" {
		return errState
	}
	db, chain, err := openRecovery(dir, os.Getenv("DIP360_RECEIPT"), mode == "1", restore == "1")
	if err != nil {
		return err
	}
	defer db.db.Close()
	s := regSession{store: db, regChain: chain, orphans: mempool.NewOrphanPool(16)}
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
	ctx, cancel := context.WithCancel(context.Background())
	var audit <-chan auditResult
	var last auditResult
	defer func() {
		cancel()
		if audit != nil {
			<-audit
		}
	}()
	for {
		var q regCommand
		var r regReply
		auto := false
		select {
		case last = <-audit:
			audit = nil
			if last.err != nil {
				return last.err
			}
			continue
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
		}
		s.paused = false
		s.continued = 0
		if auto || (q.Op != "status" && q.Op != "checkpoint" && q.Op != "sync") {
			s.progress = nil
		}
		s.reused, s.requests, s.peak, s.drains = 0, 0, 0, 0
		s.downloaded, s.window = 0, 0
		priorTip, count := s.ids[len(s.ids)-1], len(s.ordered)
		if auto {
			r.Detached, err = s.poll()
		} else if q.Op == "audit" {
			if !s.disk || audit != nil {
				err = errors.New("audit unavailable")
			} else {
				audit = db.startAudit(ctx)
				err = nil
			}
		} else if q.Op == "stats" {
			err = nil
			if s.disk {
				r.UTXO, err = db.coreStats(priorTip)
				if err != nil {
					return err
				}
			}
		} else {
			err = s.do(q, &r)
		}
		if db.fault != nil {
			return db.fault
		}
		if err != nil {
			r.Error = err.Error()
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
		r.Opened, r.Reads, r.CoinWrites, r.Switches = db.opened, db.reads, db.coinWrites, s.switches
		r.Fast, r.Replayed, r.Pages, r.Parallel = db.fast, db.replayed, s.pages, s.parallel
		r.Outages, r.Recoveries = s.outages, s.recoveries
		r.Orphans = s.orphans.Count()
		r.AutoWritten = s.autoWritten
		r.Polls, r.Failures, r.AutoBlocks, r.AutoDetached = s.polls, s.failures, s.autoBlocks, s.autoDetached
		r.Downloaded = s.downloaded
		r.Repaired = db.repair
		r.Window = s.window
		r.Continued = s.continued
		r.Paused, r.Reused, r.Requests, r.PeakDirty, r.Drains = s.paused, s.reused, s.requests, s.peak, s.drains
		r.Height = len(s.blocks)
		if r.Height > 0 {
			r.LastTxs = len(s.blocks[r.Height-1].Txs)
		}
		r.Candidate = mempool.TxIDDisplayHex(s.candidate)
		r.Tip = mempool.TxIDDisplayHex(s.ids[r.Height])
		r.Resident = s.coins.Count()
		r.Outputs = r.Resident
		r.Disk, r.Buckets = s.disk, db.buckets
		r.Auditing, r.Audited, r.AuditReceipt = audit != nil, last.height, last.receipt
		if s.disk {
			r.Outputs = db.index.live.count
		} else {
			r.UTXO = s.coins.SerializedHashLE(s.ids[r.Height])
		}
		r.Work = pow.ChainworkHex(s.work)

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
