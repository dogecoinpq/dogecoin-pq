package migration

import (
	"bytes"
	"compress/zlib"
	"encoding/binary"
	"encoding/hex"
	"strings"
	"testing"

	"github.com/dogecoinpq/dogecoin-pq/pkg/address"
	"github.com/dogecoinpq/dogecoin-pq/pkg/pqc"
)

func FuzzReplayArchive(f *testing.F) {
	planID := strings.Repeat("aa", 32)

	// Seed 1: count=1 + zlib stream with a 4-byte length prefix and minimal JSON object.
	var validShape bytes.Buffer
	_ = binary.Write(&validShape, binary.BigEndian, uint32(1))
	zw := zlib.NewWriter(&validShape)
	payload := []byte(`{"plan_id":"` + planID + `"}`)
	_ = binary.Write(zw, binary.BigEndian, uint32(len(payload)))
	_, _ = zw.Write(payload)
	_ = zw.Close()
	f.Add(validShape.Bytes())

	// Seed 2: adversarial compressed zero-bomb exceeding replay limit.
	var bomb bytes.Buffer
	_ = binary.Write(&bomb, binary.BigEndian, uint32(1))
	zb := zlib.NewWriter(&bomb)
	_ = binary.Write(zb, binary.BigEndian, uint32(64*1024))
	_, _ = zb.Write(make([]byte, 64*1024))
	_ = zb.Close()
	f.Add(bomb.Bytes())

	// Seed 3: count=0 and truncated headers.
	f.Add([]byte{0, 0, 0, 0})
	f.Add([]byte{0xff, 0xff, 0xff, 0xff})
	f.Add([]byte{})

	f.Fuzz(func(t *testing.T, plain []byte) {
		if len(plain) > 64*1024 {
			return
		}
		const fuzzLimit = 32 * 1024
		res, err := replayArchive(plain, planID, fuzzLimit)
		if err != nil {
			return
		}
		if res.SnapshotBytes <= 0 || res.SnapshotBytes > fuzzLimit {
			t.Fatalf("replayArchive returned SnapshotBytes=%d outside (0, %d]", res.SnapshotBytes, fuzzLimit)
		}
		if len(res.Entries) == 0 || len(res.Entries) > maxRecords {
			t.Fatalf("replayArchive returned %d entries", len(res.Entries))
		}
	})
}

func FuzzBuildCommitment(f *testing.F) {
	var h [32]byte
	h[0] = 0x55
	destMain, _ := address.EncodeP2PQHHash(address.Mainnet, pqc.AlgMLDSA44, h)
	destReg, _ := address.EncodeP2PQHHash(address.Regtest, pqc.AlgHybridSecp256k1MLDSA44, h)

	txid := strings.Repeat("11", 32)
	salt := strings.Repeat("22", 32)
	f.Add("D7Y55r6hNkcqDTvFW83392241362626262", destMain, txid, uint32(0), salt)
	f.Add("mrCDrCybB6J1vRfbwM5hemdJz73FwDBC8r", destReg, txid, uint32(1), salt)
	f.Add("", destReg, "", uint32(0), "")

	f.Fuzz(func(t *testing.T, legacyAddr, destPQ, txidHex string, vout uint32, saltHex string) {
		if len(legacyAddr) > 128 || len(destPQ) > 128 || len(txidHex) > 128 || len(saltHex) > 128 {
			return
		}
		intent := Intent{
			LegacyAddress: legacyAddr,
			DestPQAddress: destPQ,
			UTXO:          UTXORef{TxID: txidHex, Vout: vout},
			SaltHex:       saltHex,
		}
		c1, err := BuildCommitment(intent)
		if err != nil {
			return
		}
		c2, err := BuildCommitment(intent)
		if err != nil {
			t.Fatalf("second BuildCommitment failed: %v", err)
		}
		if c1.HashHex != c2.HashHex || c1.OpReturnHex != c2.OpReturnHex {
			t.Fatalf("BuildCommitment non-deterministic")
		}
		raw, err := hex.DecodeString(c1.OpReturnHex)
		if err != nil || len(raw) != 36 || string(raw[:4]) != "DPQ1" {
			t.Fatalf("invalid OP_RETURN payload: err=%v len=%d", err, len(raw))
		}
	})
}
