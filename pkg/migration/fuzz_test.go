package migration

import (
	"bytes"
	"compress/zlib"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"os"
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

func FuzzWalletGroups(f *testing.F) {
	// Seed 1: valid single-address batching.
	var s1 bytes.Buffer
	s1.WriteByte(0)
	_ = binary.Write(&s1, binary.BigEndian, int64(5_000_000))
	s1.WriteByte(0)
	_ = binary.Write(&s1, binary.BigEndian, int64(8_000_000))
	s1.WriteByte(1)
	_ = binary.Write(&s1, binary.BigEndian, int64(3_000_000))
	f.Add(int64(1_000_000), int64(MaxWalletFeeKoinu), s1.Bytes())

	// Seed 2: 9 same-address inputs (forces split at max 8 inputs per batch).
	var s2 bytes.Buffer
	for range 9 {
		s2.WriteByte(0)
		_ = binary.Write(&s2, binary.BigEndian, int64(2_000_000))
	}
	f.Add(int64(100_000), int64(50_000_000), s2.Bytes())

	// Seed 3: overflow / negative / boundary values.
	var s3 bytes.Buffer
	s3.WriteByte(0)
	_ = binary.Write(&s3, binary.BigEndian, int64(maxNativeValue))
	s3.WriteByte(0)
	_ = binary.Write(&s3, binary.BigEndian, int64(1))
	f.Add(int64(1_000), int64(10_000_000), s3.Bytes())
	f.Add(int64(0), int64(0), []byte{})

	addrs := []string{
		"mrCDrCybB6J1vRfbwM5hemdJz73FwDBC8r",
		"n2eMqTT929pb1RDNuqEnxdaLau1rxy3efi",
		"mgCX7h4eB1t3L6o4M8x4F2pQ9aZ1kR7uV3",
		"mwmF3s9qE2pL8vX5cB4nH1jK7tR6yU9wA2",
	}

	f.Fuzz(func(t *testing.T, rate, feeLimit int64, raw []byte) {
		if len(raw) > 9*64 {
			return
		}
		var inputs []Input
		for i := 0; i+9 <= len(raw); i += 9 {
			addr := addrs[int(raw[i])%len(addrs)]
			val := int64(binary.BigEndian.Uint64(raw[i+1 : i+9]))
			inputs = append(inputs, Input{
				TxID:    strings.Repeat("ab", 32),
				Vout:    uint32(len(inputs)),
				Address: addr,
				Value:   val,
			})
		}
		groups, err := walletGroups(LegacySnapshot{Inputs: inputs}, rate, feeLimit)
		if err != nil {
			return
		}
		if len(groups) == 0 || len(groups) > 32 {
			t.Fatalf("walletGroups returned %d batches", len(groups))
		}
		var totalFee, totalInputs int64
		var totalValue int64
		for gi, g := range groups {
			if len(g.Inputs) == 0 || len(g.Inputs) > 8 {
				t.Fatalf("batch %d has %d inputs", gi, len(g.Inputs))
			}
			if g.Fee <= 0 || g.Fee > 100_000_000 {
				t.Fatalf("batch %d fee=%d out of bounds", gi, g.Fee)
			}
			if g.Transfer < 1_000_000 {
				t.Fatalf("batch %d transfer=%d below dust floor", gi, g.Transfer)
			}
			var batchSum int64
			for _, in := range g.Inputs {
				if in.Address != g.Inputs[0].Address {
					t.Fatalf("batch %d mixed source addresses %q and %q", gi, g.Inputs[0].Address, in.Address)
				}
				if in.Value <= 0 || in.Value > maxNativeValue-totalValue {
					t.Fatalf("batch %d value overflow: %d", gi, in.Value)
				}
				batchSum += in.Value
				totalValue += in.Value
			}
			if g.Fee+g.Transfer != batchSum {
				t.Fatalf("batch %d conservation failed: fee=%d + transfer=%d != %d", gi, g.Fee, g.Transfer, batchSum)
			}
			totalFee += g.Fee
			totalInputs += int64(len(g.Inputs))
		}
		if totalFee > feeLimit {
			t.Fatalf("totalFee=%d exceeded feeLimit=%d", totalFee, feeLimit)
		}
		if totalInputs != int64(len(inputs)) {
			t.Fatalf("consumed %d inputs, want %d", totalInputs, len(inputs))
		}
	})
}

func FuzzReadWalletEnvelope(f *testing.F) {
	review := WalletReview{
		Tip:      strings.Repeat("11", 32),
		Rate:     1_000_000,
		MaxFee:   10_000_000,
		Fee:      500_000,
		Transfer: 9_500_000,
		Batches: []UpgradeReview{{
			Account:  0,
			Index:    0,
			Fee:      500_000,
			Transfer: 9_500_000,
			PlanID:   strings.Repeat("22", 32),
		}},
	}
	review.PlanID = review.digest()
	validJSON, err := json.Marshal(walletRecord{
		Plan:    review,
		Attempt: WalletAttempt{PlanID: review.PlanID, TxIDs: []string{strings.Repeat("33", 32)}},
	})
	if err != nil {
		f.Fatal(err)
	}
	f.Add(true, review.PlanID, validJSON)
	f.Add(false, review.PlanID, validJSON)
	f.Add(true, review.PlanID, []byte(`{"Plan":{},"Plan":{}}`))
	f.Add(true, strings.Repeat("ff", 32), validJSON)
	f.Add(false, "", []byte{})

	var key [32]byte
	key[0] = 0x42
	key[31] = 0x99

	f.Fuzz(func(t *testing.T, sealPayload bool, plan string, payload []byte) {
		if len(plan) > 128 || len(payload) > 32*1024 {
			return
		}
		dir := t.TempDir()
		root, err := os.OpenRoot(dir)
		if err != nil {
			t.Fatal(err)
		}
		defer root.Close()

		wire := payload
		if sealPayload {
			aead, aad, err := walletCipher(key, plan, walletFile)
			if err != nil {
				return
			}
			wire = aead.Seal(nil, nil, payload, aad)
		}
		if err := root.WriteFile(walletFile, wire, 0o600); err != nil {
			t.Fatal(err)
		}
		saved, err := loadWallet(root, key, plan)
		if err != nil {
			return
		}
		// Any accepted wallet record must have matching digest, matching attempt length,
		// and fail cross-plan and cross-filename AAD verification.
		if !sameID(saved.Plan.digest(), plan) || !sameID(saved.Plan.PlanID, plan) || !sameID(saved.Attempt.PlanID, plan) {
			t.Fatalf("accepted mismatched plan record")
		}
		if len(saved.Attempt.TxIDs) != len(saved.Plan.Batches) {
			t.Fatalf("accepted mismatched TxID count")
		}
		otherPlan := strings.Repeat("aa", 32)
		if sameID(otherPlan, plan) {
			otherPlan = strings.Repeat("bb", 32)
		}
		if _, err := loadWallet(root, key, otherPlan); err == nil {
			t.Fatalf("cross-plan wallet open unexpectedly succeeded")
		}
		if err := root.WriteFile(watchFile, wire, 0o600); err != nil {
			t.Fatal(err)
		}
		var snap LegacySnapshot
		if err := readWallet(root, key, plan, watchFile, &snap); err == nil {
			t.Fatalf("cross-filename AAD wallet open unexpectedly succeeded")
		}
	})
}

func FuzzPartitionWallet(f *testing.F) {
	var seed bytes.Buffer
	for i := range 20 {
		seed.WriteByte(byte(i % 4))
		_ = binary.Write(&seed, binary.BigEndian, int64(2_000_000))
	}
	f.Add(int64(1_000_000), int64(MaxWalletFeeKoinu), uint8(maxWalletBatches), seed.Bytes())
	f.Add(int64(1_000_000), int64(MaxWalletFeeKoinu), uint8(32), seed.Bytes())
	f.Add(int64(10_000), int64(1_000_000), uint8(0), []byte{})

	addrs := []string{
		"mrCDrCybB6J1vRfbwM5hemdJz73FwDBC8r",
		"n2eMqTT929pb1RDNuqEnxdaLau1rxy3efi",
		"mgCX7h4eB1t3L6o4M8x4F2pQ9aZ1kR7uV3",
		"mwmF3s9qE2pL8vX5cB4nH1jK7tR6yU9wA2",
	}

	f.Fuzz(func(t *testing.T, rate, feeLimit int64, limByte uint8, raw []byte) {
		if len(raw) > 9*160 {
			return
		}
		limit := int(limByte)
		if limit > maxWalletBatches {
			limit = maxWalletBatches
		}
		var inputs []Input
		for i := 0; i+9 <= len(raw); i += 9 {
			addr := addrs[int(raw[i])%len(addrs)]
			val := int64(binary.BigEndian.Uint64(raw[i+1 : i+9]))
			inputs = append(inputs, Input{
				TxID:    strings.Repeat("cd", 32),
				Vout:    uint32(len(inputs)),
				Address: addr,
				Value:   val,
			})
		}
		groups, err := partitionWallet(LegacySnapshot{Inputs: inputs}, rate, feeLimit, limit)
		if err != nil {
			return
		}
		if limit <= 0 || len(groups) == 0 || len(groups) > limit {
			t.Fatalf("partitionWallet returned %d groups for limit=%d", len(groups), limit)
		}
		var totalFee, totalInputs, totalValue int64
		for gi, g := range groups {
			if len(g.Inputs) == 0 || len(g.Inputs) > WalletPageSize {
				t.Fatalf("group %d has %d inputs", gi, len(g.Inputs))
			}
			if g.Fee <= 0 || g.Fee > 100_000_000 || g.Transfer < 1_000_000 {
				t.Fatalf("group %d invalid fee=%d transfer=%d", gi, g.Fee, g.Transfer)
			}
			var sum int64
			for _, in := range g.Inputs {
				if in.Address != g.Inputs[0].Address {
					t.Fatalf("group %d mixed addresses", gi)
				}
				if in.Value <= 0 || in.Value > maxNativeValue-totalValue {
					t.Fatalf("group %d value overflow", gi)
				}
				sum += in.Value
				totalValue += in.Value
			}
			if g.Fee+g.Transfer != sum {
				t.Fatalf("group %d koinu conservation mismatch", gi)
			}
			totalFee += g.Fee
			totalInputs += int64(len(g.Inputs))
		}
		if totalFee > feeLimit || totalInputs != int64(len(inputs)) {
			t.Fatalf("aggregate mismatch: fee=%d limit=%d inputs=%d/%d", totalFee, feeLimit, totalInputs, len(inputs))
		}
	})
}
