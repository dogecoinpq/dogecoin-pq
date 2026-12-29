package psbtpq

import (
	"bytes"
	"testing"

	"github.com/dogecoinpq/dogecoin-pq/pkg/address"
	"github.com/dogecoinpq/dogecoin-pq/pkg/pqc"
	"github.com/dogecoinpq/dogecoin-pq/pkg/txv3"
)

func FuzzUnmarshalBinary(f *testing.F) {
	spk, err := txv3.P2PQHScriptPubKey(pqc.AlgMLDSA44, [32]byte{0x11})
	if err == nil {
		tx := &txv3.Tx{
			Version: txv3.Version3,
			Inputs: []txv3.TxIn{{
				PrevTxID: [32]byte{0x22},
				PrevVout: 0,
				Sequence: 0xffffffff,
			}},
			Outputs: []txv3.TxOut{{
				ValueKoinu:   90_000_000,
				ScriptPubKey: spk,
			}},
		}
		prev := []txv3.TxOut{{
			ValueKoinu:   100_000_000,
			ScriptPubKey: spk,
		}}
		if env, err := New(address.Regtest, tx, prev); err == nil {
			if raw, err := env.MarshalBinary(); err == nil {
				f.Add(raw)
			}
			_ = env.SetInputOrigin(0, KeyOrigin{
				MasterFingerprint: [4]byte{1, 2, 3, 4},
				Algorithm:         pqc.AlgMLDSA44,
				Path:              []uint32{0x8000002c, 0x80000003, 0x80000000, 0x80000000, 0x80000000},
			})
			_ = env.SetOutputChangeOrigin(0, KeyOrigin{
				MasterFingerprint: [4]byte{1, 2, 3, 4},
				Algorithm:         pqc.AlgMLDSA44,
				Path:              []uint32{0x8000002c, 0x80000003, 0x80000000, 0x80000001, 0x80000000},
			})
			if raw, err := env.MarshalBinary(); err == nil {
				f.Add(raw)
			}
		}
	}
	f.Add([]byte("DPQP\x01\x03"))
	f.Add([]byte{})

	f.Fuzz(func(t *testing.T, raw []byte) {
		if len(raw) > MaxEnvelopeBytes+64 {
			return
		}
		env, err := UnmarshalBinary(raw)
		if err != nil {
			return
		}
		reencoded, err := env.MarshalBinary()
		if err != nil {
			t.Fatalf("MarshalBinary failed on unmarshaled envelope: %v", err)
		}
		if !bytes.Equal(raw, reencoded) {
			t.Fatalf("non-canonical PSBT-PQ envelope accepted: len(raw)=%d len(reencoded)=%d", len(raw), len(reencoded))
		}
		if _, err := env.EnvelopeID(); err != nil {
			t.Fatalf("EnvelopeID failed on unmarshaled envelope: %v", err)
		}
		if _, err := env.Inspect(); err != nil {
			t.Fatalf("Inspect failed on unmarshaled envelope: %v", err)
		}
	})
}

func FuzzReceiveReports(f *testing.F) {
	sid := sessionID{1, 2, 3, 4, 5, 6, 7, 8}
	var reqBuf, signedBuf, refusedBuf bytes.Buffer
	_ = sendReports(&reqBuf, request, sid, []byte("hello-dogecoin-pq-framed-transport-payload-exceeding-42-bytes"))
	_ = sendReports(&signedBuf, signed, sid, []byte("signed-payload"))
	_ = sendReports(&refusedBuf, refused, sid, []byte{0})

	f.Add(reqBuf.Bytes(), false)
	f.Add(signedBuf.Bytes(), true)
	f.Add(refusedBuf.Bytes(), true)
	f.Add(make([]byte, ReportSize), false)
	f.Add([]byte{}, false)

	f.Fuzz(func(t *testing.T, wire []byte, expectSession bool) {
		if len(wire) > 2*DeviceMaxBytes {
			return
		}
		var expect sessionID
		if expectSession && len(wire) >= 14 {
			copy(expect[:], wire[6:14])
		}
		gotID, payload, err := receiveReports(bytes.NewReader(wire), expect)
		if err != nil {
			return
		}
		if gotID == (sessionID{}) {
			t.Fatalf("receiveReports accepted zero sessionID")
		}
		if len(payload) == 0 || len(payload) > DeviceMaxBytes {
			t.Fatalf("receiveReports returned out-of-bounds payload length %d", len(payload))
		}
		// Re-framing the decoded payload must succeed and round-trip identically.
		kind := request
		if expect != (sessionID{}) {
			kind = signed
		}
		var round bytes.Buffer
		if err := sendReports(&round, kind, gotID, payload); err != nil {
			t.Fatalf("sendReports failed on received payload: %v", err)
		}
		id2, payload2, err := receiveReports(bytes.NewReader(round.Bytes()), expect)
		if err != nil || id2 != gotID || !bytes.Equal(payload2, payload) {
			t.Fatalf("framed round-trip mismatch: err=%v idMatch=%v payloadMatch=%v", err, id2 == gotID, bytes.Equal(payload2, payload))
		}
	})
}
