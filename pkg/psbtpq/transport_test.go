package psbtpq

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"hash/crc32"
	"io"
	"net"
	"os"
	"strconv"
	"testing"
	"testing/iotest"
	"time"

	"github.com/dogecoinpq/dogecoin-pq/pkg/recovery"
	"github.com/dogecoinpq/dogecoin-pq/pkg/txv3"
)

type shortReport struct{}

func (shortReport) Write(p []byte) (int, error) { return len(p) - 1, nil }

func TestDeviceReports(t *testing.T) {
	id := sessionID{1, 2, 3, 4, 5, 6, 7, 8}
	var buf bytes.Buffer
	const golden = "445051460101010203040506070800000300aabbcc0000000000000000000000000000000000000000000000000000000000000000000000000000004cf3786c"
	if err := sendReports(&buf, request, id, []byte{0xaa, 0xbb, 0xcc}); err != nil || hex.EncodeToString(buf.Bytes()) != golden {
		t.Fatal("frame vector")
	}

	for _, n := range []int{1, 41, 42, 43, 84, DeviceMaxBytes} {
		buf.Reset()
		data := bytes.Repeat([]byte{0xa5}, n)
		if err := sendReports(&buf, request, id, data); err != nil {
			t.Fatal(err)
		}
		got, raw, err := receiveReports(iotest.OneByteReader(&buf), sessionID{})
		if err != nil || got != id || !bytes.Equal(data, raw) || buf.Len() != 0 {
			t.Fatal("fragmentation", n, err)
		}
	}
	if sendReports(io.Discard, request, id, make([]byte, DeviceMaxBytes+1)) == nil || sendReports(shortReport{}, request, id, []byte{1}) != io.ErrShortWrite {
		t.Fatal("write limit")
	}
	if err := sendReports(&buf, signed, id, make([]byte, 43)); err != nil {
		t.Fatal(err)
	}
	reject := func(raw []byte) {
		t.Helper()
		if _, p, err := receiveReports(bytes.NewReader(raw), id); err == nil || p != nil {
			t.Fatal("accepted corrupt reports")
		}
	}
	for _, code := range []byte{refused, invalid, 0xff} {
		var status bytes.Buffer
		if err := sendReports(&status, code, id, []byte{1}); err != nil {
			t.Fatal(err)
		}
		if _, _, err := receiveReports(&status, id); !errors.Is(err, ErrTransport) {
			t.Fatal("bad status accepted")
		}
	}
	all := buf.Bytes()
	for i := 0; i < len(all); i++ {
		reject(all[:i])
	}
	corrupt := bytes.Clone(all)
	corrupt[18] ^= 1
	reject(corrupt)
	for _, pos := range []int{0, 4, 5, 6, 14, 17, 64 + 5, 64 + 6, 64 + 14, 64 + 16, 64 + 19} {
		raw := bytes.Clone(all)
		raw[pos] ^= 1
		frame := raw[pos/64*64:]
		binary.LittleEndian.PutUint32(frame[60:], crc32.Checksum(frame[:60], crcTable))
		reject(raw)
	}
	for _, n := range []uint16{0, DeviceMaxBytes + 1} {
		raw := bytes.Clone(all)
		binary.LittleEndian.PutUint16(raw[16:], n)
		binary.LittleEndian.PutUint32(raw[60:], crc32.Checksum(raw[:60], crcTable))
		reject(raw)
	}
}

func TestDeviceTimeout(t *testing.T) {
	h, d := net.Pipe()
	defer h.Close()
	defer d.Close()
	if err := ServeDevice(d, time.Now().Add(50*time.Millisecond), nil, nil, nil); !errors.Is(err, os.ErrDeadlineExceeded) && !errors.Is(err, ErrTransport) {
		t.Fatal(err)
	}
}

func testDeviceExchange(t *testing.T, wire []byte, wallets *recovery.MultiWallet, trusted map[OutpointID]txv3.TxOut) {
	t.Helper()
	run := func(host, device DeviceLink, approve bool, coins map[OutpointID]txv3.TxOut, want error) {
		t.Helper()
		deadline := time.Now().Add(20 * time.Second)
		done := make(chan error, 1)
		displayed := 0
		go func() {
			done <- ServeDevice(device, deadline, wallets, coins, func(r DeviceReview) bool {
				displayed++
				return approve && r.Summary.FeeKoinu == 10000000 && r.Summary.VerifiedChangeKoinu == 30000000
			})
		}()
		reply, err := ExchangeDevice(host, deadline, wire)
		deviceErr := <-done
		if !errors.Is(err, want) || !errors.Is(deviceErr, want) {
			t.Fatalf("host %v, device %v, expected %v", err, deviceErr, want)
		}
		if (coins == nil && displayed != 0) || (coins != nil && displayed != 1) {
			t.Fatal("display count")
		}
		if want != nil {
			if reply != nil {
				t.Fatal("partial response on rejection")
			}
			return
		}
		// An origin is not signed by Tx v3. A valid signature on the same
		// transaction with altered metadata must still fail the host check.
		e, err := UnmarshalBinary(reply)
		if err != nil {
			t.Fatal(err)
		}
		e.Inputs[0].Origin.MasterFingerprint[0] ^= 1
		altered, err := e.MarshalBinary()
		if err != nil || !errors.Is(verifyReply(wire, altered), ErrTransport) {
			t.Fatal("substituted origin", err)
		}
		if verifyReply(wire, wire) == nil {
			t.Fatal("unsigned reply")
		}
		t.Logf("verified %d request bytes and %d signed response bytes", len(wire), len(reply))
	}
	for _, want := range []error{nil, ErrDeclined, ErrDevicePolicy} {
		h, d := net.Pipe()
		coins := trusted
		if want == ErrDevicePolicy {
			coins = nil
		}
		run(h, d, want == nil, coins, want)
		h.Close()
		d.Close()
	}
	// No responding device, and no implicit retries.
	h, d := net.Pipe()
	defer h.Close()
	defer d.Close()
	if raw, err := ExchangeDevice(h, time.Now().Add(50*time.Millisecond), wire); raw != nil || (!errors.Is(err, os.ErrDeadlineExceeded) && !errors.Is(err, ErrTransport)) {
		t.Fatal("host timeout", err)
	}

	// A buffered link that ignores deadlines must never receive even an
	// error report after the local display returns too late.
	link := new(bufferedLink)
	if err := sendReports(link, request, sessionID{1}, wire); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(500 * time.Millisecond)
	if err := ServeDevice(link, deadline, wallets, trusted, func(DeviceReview) bool {
		time.Sleep(time.Until(deadline))
		return true
	}); !errors.Is(err, ErrTransport) || link.Len() != 0 {
		t.Fatal("late approval produced a response", err)
	}

	// Optional raw PTY pair inherited from tools/check_device_link.py.
	if os.Getenv("DPQ_TEST_PTY_HOST") != "" {
		endpoint := func(name string) *os.File {
			fd, err := strconv.Atoi(os.Getenv(name))
			if err != nil || fd < 3 {
				t.Fatal("invalid inherited test descriptor")
			}
			f := os.NewFile(uintptr(fd), name)
			if f == nil {
				t.Fatal("missing PTY")
			}
			t.Cleanup(func() { f.Close() })
			return f
		}
		if os.Getenv("DPQ_TEST_PTY_MODE") == "paired" {
			id, pin, err := NewSimulatorIdentity()
			if err != nil {
				t.Fatal(err)
			}
			defer id.Close()
			host, device := serialConn{endpoint("DPQ_TEST_PTY_HOST")}, serialConn{endpoint("DPQ_TEST_PTY_DEVICE")}
			limit := time.Now().Add(20 * time.Second)
			done := make(chan error, 1)
			go func() {
				done <- id.ServeAuthenticated(device, limit, wallets, trusted, func(r DeviceReview) bool {
					return len(r.Paths) == 2 && r.Summary.VerifiedChangeKoinu == 30000000 && r.Summary.FeeKoinu == 10000000
				})
			}()
			reply, err := ExchangeAuthenticated(host, limit, pin, wire)
			if deviceErr := <-done; err != nil || deviceErr != nil || len(reply) == 0 {
				t.Fatalf("paired PTY host=%v device=%v", err, deviceErr)
			}
			t.Logf("paired PTY exchange passed (%d request bytes, %d signed response bytes)", len(wire), len(reply))
			return
		}
		run(endpoint("DPQ_TEST_PTY_HOST"), endpoint("DPQ_TEST_PTY_DEVICE"), true, trusted, nil)
		t.Log("raw PTY exchange passed")
	}
}

type bufferedLink struct{ bytes.Buffer }

func (*bufferedLink) SetDeadline(time.Time) error { return nil }

// Only the serial byte stream and deadlines are used by TLS in this test.
type serialConn struct{ *os.File }

func (serialConn) LocalAddr() net.Addr  { return &net.UnixAddr{Net: "pty"} }
func (serialConn) RemoteAddr() net.Addr { return &net.UnixAddr{Net: "pty"} }
