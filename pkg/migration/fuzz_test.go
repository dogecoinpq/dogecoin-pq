package migration

import (
	"bytes"
	"compress/zlib"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"strings"
	"testing"

	"github.com/cloudflare/circl/sign/mldsa/mldsa44"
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

func FuzzUpgradeProofVerify(f *testing.F) {
	pub, priv, err := mldsa44.GenerateKey(rand.Reader)
	if err != nil {
		f.Fatal(err)
	}
	program := sha256.Sum256(append([]byte{1}, pub.Bytes()...))
	plan := [32]byte{0x11}
	nonce := [32]byte{0x22}
	instance := [32]byte{0x33}
	h := sha256.New()
	h.Write([]byte("dogecoin-pq:regtest:dip360-upgrade-proof:v1\x00"))
	h.Write([]byte{1})
	h.Write(plan[:])
	h.Write(nonce[:])
	h.Write(instance[:])
	sig := make([]byte, mldsa44.SignatureSize)
	if err := mldsa44.SignTo(priv, h.Sum(nil), nil, false, sig); err != nil {
		f.Fatal(err)
	}
	pubHex := hex.EncodeToString(pub.Bytes())
	sigHex := hex.EncodeToString(sig)
	instHex := hex.EncodeToString(instance[:])

	f.Add(program[:], byte(1), plan[:], nonce[:], instHex, pubHex, sigHex)
	f.Add(program[:], byte(2), plan[:], nonce[:], instHex, pubHex, sigHex)
	f.Add(program[:], byte(1), plan[:], nonce[:], strings.Repeat("00", 32), pubHex, sigHex)
	f.Add([]byte{}, byte(0), []byte{}, []byte{}, "", "", "")

	f.Fuzz(func(t *testing.T, progBytes []byte, role byte, planBytes, nonceBytes []byte, instStr, pubStr, sigStr string) {
		if len(instStr) > 128 || len(pubStr) > 4096 || len(sigStr) > 8192 {
			return
		}
		var prog, pl, nc [32]byte
		copy(prog[:], progBytes)
		copy(pl[:], planBytes)
		copy(nc[:], nonceBytes)
		p := upgradeProof{Instance: instStr, PublicKey: pubStr, Signature: sigStr}
		if !p.verify(prog, role, pl, nc) {
			return
		}
		// Any accepted proof must have canonical exact hex lengths, non-zero instance,
		// and reject a role flip or nonce flip.
		if len(instStr) != 64 || len(pubStr) != 2*mldsa44.PublicKeySize || len(sigStr) != 2*mldsa44.SignatureSize {
			t.Fatalf("accepted non-canonical hex lengths")
		}
		if p.verify(prog, role^1, pl, nc) {
			t.Fatalf("accepted flipped role")
		}
		nc2 := nc
		nc2[0] ^= 0x01
		if p.verify(prog, role, pl, nc2) {
			t.Fatalf("accepted mutated nonce")
		}
	})
}
