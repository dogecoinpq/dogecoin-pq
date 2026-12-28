package psbtpq

import (
	"bytes"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"hash/crc32"
	"io"
	"time"

	"github.com/dogecoinpq/dogecoin-pq/pkg/address"
	"github.com/dogecoinpq/dogecoin-pq/pkg/recovery"
	"github.com/dogecoinpq/dogecoin-pq/pkg/txv3"
)

// DeviceLink carries raw 64-byte records without a HID report ID. One
// exchange owns one fresh link. The caller closes it even on success.
type DeviceLink interface {
	io.ReadWriter
	SetDeadline(time.Time) error
}

const (
	ReportSize       = 64
	payloadSize      = 42
	request     byte = 1
	signed      byte = 2
	refused     byte = 3
	invalid     byte = 4
)

var ErrTransport = errors.New("psbtpq: invalid device exchange")
var crcTable = crc32.MakeTable(crc32.Castagnoli)

type sessionID [8]byte

func sendReports(w io.Writer, kind byte, id sessionID, data []byte) error {
	if len(data) == 0 || len(data) > DeviceMaxBytes || id == (sessionID{}) {
		return ErrTransport
	}
	for offset := 0; offset < len(data); offset += payloadSize {
		var frame [ReportSize]byte
		copy(frame[:], "DPQF")
		frame[4], frame[5] = 1, kind
		copy(frame[6:14], id[:])
		binary.LittleEndian.PutUint16(frame[14:16], uint16(offset/payloadSize))
		binary.LittleEndian.PutUint16(frame[16:18], uint16(len(data)))
		copy(frame[18:60], data[offset:])
		binary.LittleEndian.PutUint32(frame[60:], crc32.Checksum(frame[:60], crcTable))
		n, err := w.Write(frame[:])
		if err != nil {
			return err
		}
		if n != ReportSize {
			return io.ErrShortWrite
		}
	}
	return nil
}

// Receive exactly one message. Never drain or resynchronize a broken link.
func receiveReports(r io.Reader, expect sessionID) (sessionID, []byte, error) {
	var id sessionID
	var data []byte
	for offset := 0; ; offset += payloadSize {
		var f [ReportSize]byte
		if _, err := io.ReadFull(r, f[:]); err != nil {
			return sessionID{}, nil, err
		}
		seq := int(binary.LittleEndian.Uint16(f[14:16]))
		size := int(binary.LittleEndian.Uint16(f[16:18]))
		if string(f[:5]) != "DPQF\x01" || size == 0 || size > DeviceMaxBytes || seq != offset/payloadSize ||
			binary.LittleEndian.Uint32(f[60:]) != crc32.Checksum(f[:60], crcTable) {
			return sessionID{}, nil, ErrTransport
		}
		cur := sessionID(f[6:14])
		if offset == 0 {
			id = cur
			if id == (sessionID{}) || (expect != (sessionID{}) && id != expect) {
				return sessionID{}, nil, ErrTransport
			}
		} else if cur != id || size != len(data) {
			return sessionID{}, nil, ErrTransport
		}
		n := min(payloadSize, size-offset)
		for _, pad := range f[18+n : 60] {
			if pad != 0 {
				return sessionID{}, nil, ErrTransport
			}
		}
		if expect == (sessionID{}) {
			if f[5] != request {
				return sessionID{}, nil, ErrTransport
			}
		} else if f[5] != signed {
			if offset != 0 || size != 1 || f[18] != 0 {
				return sessionID{}, nil, ErrTransport
			}
			switch f[5] {
			case refused:
				return id, nil, ErrDeclined
			case invalid:
				return id, nil, ErrDevicePolicy
			default:
				return sessionID{}, nil, ErrTransport
			}
		}
		if offset == 0 {
			data = make([]byte, size)
		}
		copy(data[offset:], f[18:18+n])
		if offset+n == size {
			return id, data, nil
		}
	}
}

func startLink(link DeviceLink, deadline time.Time) error {
	if link == nil || !deadline.After(time.Now()) {
		return ErrTransport
	}
	return link.SetDeadline(deadline)
}

// ServeDevice processes a single Regtest request. Trusted inputs and the
// approval callback are local. Only fixed status codes go back on rejection.
func ServeDevice(link DeviceLink, deadline time.Time, wallets *recovery.MultiWallet, trusted map[OutpointID]txv3.TxOut, confirm func(DeviceReview) bool) error {
	if err := startLink(link, deadline); err != nil {
		return err
	}
	id, raw, err := receiveReports(link, sessionID{})
	if err != nil {
		return err
	}
	result, err := SignOnDevice(bytes.NewReader(raw), address.Regtest, wallets, trusted, func(r DeviceReview) bool {
		return confirm != nil && time.Now().Before(deadline) && confirm(r) && time.Now().Before(deadline)
	})
	if !time.Now().Before(deadline) {
		return ErrTransport
	}
	if err != nil {
		code := invalid
		if errors.Is(err, ErrDeclined) {
			code = refused
		}
		if writeErr := sendReports(link, code, id, []byte{0}); writeErr != nil {
			return writeErr
		}
		return err
	}
	return sendReports(link, signed, id, result)
}

// ExchangeDevice verifies all signatures and compares the entire unsigned
// envelope, including origin metadata not covered by EnvelopeID.
func ExchangeDevice(link DeviceLink, deadline time.Time, unsigned []byte) ([]byte, error) {
	if len(unsigned) > DeviceMaxBytes {
		return nil, ErrBoundsExceeded
	}
	original := bytes.Clone(unsigned)
	e, err := UnmarshalBinary(original)
	if err != nil {
		return nil, err
	}
	if e.Network != address.Regtest || len(e.Inputs) > DeviceMaxInputs || len(e.Outputs) > DeviceMaxOutputs {
		return nil, ErrDevicePolicy
	}
	for _, in := range e.Inputs {
		if _, _, ok := txv3.ParseP2PQHScriptPubKey(in.Prevout.ScriptPubKey); !ok || in.PartialSig != nil || in.Origin == nil || in.SigHashType != txv3.SigHashAll {
			return nil, ErrDevicePolicy
		}
	}
	if err := startLink(link, deadline); err != nil {
		return nil, err
	}
	var id sessionID
	for id == (sessionID{}) {
		if _, err := rand.Read(id[:]); err != nil {
			return nil, err
		}
	}
	if err := sendReports(link, request, id, original); err != nil {
		return nil, err
	}
	_, raw, err := receiveReports(link, id)
	if err != nil {
		return nil, err
	}
	if err := verifyReply(original, raw); err != nil {
		return nil, err
	}
	return raw, nil
}

func verifyReply(original, raw []byte) error {
	e, err := UnmarshalBinary(raw)
	if err != nil {
		return err
	}
	if _, err := e.Finalize(); err != nil {
		return err
	}
	for i := range e.Inputs {
		if e.Inputs[i].PartialSig == nil {
			return ErrTransport
		}
		e.Inputs[i].PartialSig = nil
	}
	b, err := e.MarshalBinary()
	if err != nil || !bytes.Equal(b, original) {
		return ErrTransport
	}
	return nil
}
