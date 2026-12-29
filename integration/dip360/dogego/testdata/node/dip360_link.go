//go:build dip360regtest

package node

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"slices"
	"strconv"
	"time"

	"dogego/mempool"
	"dogego/pow"
	"dogego/wire"
)

// Only the stdin controller can choose a port. No host, RPC, data path,
// coins, block hashes, network selector or peer discovery in the interface.
type regCommand struct {
	Op   string
	Port uint16
	Raw  []byte
	ID   string
}

type regReply struct {
	Height, Outputs, Detached, LastTxs int
	Tip, Work, UTXO, Candidate         string
	Pool                               []string
	Received                           []byte
	Error                              string
}

type regSession struct {
	*regChain
	link      *MsgWriter
	candidate [32]byte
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
	if err := conn.SetReadDeadline(time.Now().Add(30 * time.Second)); err != nil {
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

func (s *regSession) download() (int, error) {
	locator := slices.Clone(s.ids)
	slices.Reverse(locator)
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
	branch := make([]*wire.ParsedBlock, 0, len(headers))
	for _, h := range headers {
		if prev != [32]byte(h.Header80[4:36]) {
			return 0, errors.New("disconnected headers")
		}
		id := pow.BlockHashLE(h.Header80)
		if err := s.inv("getdata", wire.InvTypeWitnessBlock, id); err != nil {
			return 0, err
		}
		raw, err := s.read("block")
		if err != nil {
			return 0, err
		}
		if len(raw) > regMaxBlock {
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
		branch = append(branch, pb)
		prev = id
	}
	s.candidate = prev
	return s.activate(fork, branch)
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
			if err = s.admit(raw); err != nil {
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

func (s *regSession) do(q regCommand, r *regReply) error {
	var err error
	if q.Op == "sync" {
		if err = s.open(q.Port); err != nil {
			s.close()
			return err
		}
		r.Detached, err = s.download()
		if err != nil {
			s.close()
		}
		return err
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
// lives in this process. Sync stages whole branches before replacing it.
func RunDIP360Regtest(in io.Reader, out io.Writer) error {
	s := regSession{regChain: newRegChain()}
	defer s.close()
	scan := bufio.NewScanner(in)
	scan.Buffer(nil, 512<<10)
	enc := json.NewEncoder(out)
	for scan.Scan() {
		var q regCommand
		if err := json.Unmarshal(scan.Bytes(), &q); err != nil {
			return err
		}
		var r regReply
		if err := s.do(q, &r); err != nil {
			r.Error = err.Error()
		}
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
	return scan.Err()
}
