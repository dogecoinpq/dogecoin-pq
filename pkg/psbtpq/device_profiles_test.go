package psbtpq

import (
	"bytes"
	"errors"
	"net"
	"testing"
	"time"

	"github.com/dogecoinpq/dogecoin-pq/pkg/address"
	"github.com/dogecoinpq/dogecoin-pq/pkg/hd"
	"github.com/dogecoinpq/dogecoin-pq/pkg/pqc"
	"github.com/dogecoinpq/dogecoin-pq/pkg/recovery"
	"github.com/dogecoinpq/dogecoin-pq/pkg/txv3"
)

func dpqfReportCount(n int) int {
	if n <= 0 {
		return 0
	}
	return (n + payloadSize - 1) / payloadSize
}

func setupSingleAlgMultiWallet(t *testing.T, net address.Network, alg pqc.AlgorithmID, acct uint32) (*recovery.MultiWallet, KeyOrigin, KeyOrigin, []byte, []byte) {
	t.Helper()
	plan := recovery.Plan{Network: net, Profile: recovery.P2PQH, Algorithm: alg, Account: acct, Counts: [3]uint32{1, 1, 1}}
	w, snap, k, err := recovery.Generate(plan)
	if err != nil {
		t.Fatalf("recovery.Generate(0x%02x): %v", byte(alg), err)
	}
	defer clear(k)
	_, recvKP, err := w.P2PQHKey(hd.ChangeExternal, 0)
	if err != nil {
		t.Fatalf("P2PQHKey(ext): %v", err)
	}
	_, chgKP, err := w.P2PQHKey(hd.ChangeInternal, 0)
	if err != nil {
		t.Fatalf("P2PQHKey(int): %v", err)
	}
	w.Close()
	clear(recvKP.PrivateKey)
	clear(chgKP.PrivateKey)

	fp, err := AccountFingerprint(net, alg, acct, recvKP.PublicKey)
	if err != nil {
		t.Fatalf("AccountFingerprint: %v", err)
	}
	inOrigin, err := OriginFromHDPath(fp, hd.Path{Network: net, Algorithm: alg, Account: acct, Change: hd.ChangeExternal, Index: 0})
	if err != nil {
		t.Fatalf("OriginFromHDPath(in): %v", err)
	}
	chgOrigin, err := OriginFromHDPath(fp, hd.Path{Network: net, Algorithm: alg, Account: acct, Change: hd.ChangeInternal, Index: 0})
	if err != nil {
		t.Fatalf("OriginFromHDPath(chg): %v", err)
	}

	blob, mkey, err := recovery.PackMulti([]recovery.AccountSource{{
		Snapshot: snap,
		Key:      k,
		State:    recovery.AccountState{Plan: plan, Next: [3]uint32{1, 1}},
	}}, net)
	clear(snap)
	if err != nil {
		t.Fatalf("PackMulti: %v", err)
	}
	defer clear(mkey)

	set, err := recovery.RestoreMulti(blob, mkey, net)
	if err != nil {
		t.Fatalf("RestoreMulti: %v", err)
	}
	t.Cleanup(func() { set.Close() })
	return set, inOrigin, chgOrigin, mustP2PQHScript(t, recvKP), mustP2PQHScript(t, chgKP)
}

func buildDeviceTx(t *testing.T, net address.Network, numInputs int, inOrigin, chgOrigin KeyOrigin, inSPK, chgSPK, extSPK []byte) ([]byte, map[OutpointID]txv3.TxOut, []txv3.TxOut) {
	t.Helper()
	tx := &txv3.Tx{Version: txv3.Version3}
	trusted := make(map[OutpointID]txv3.TxOut, numInputs)
	prev := make([]txv3.TxOut, numInputs)
	const perIn = int64(100_000_000)
	for i := 0; i < numInputs; i++ {
		var id [32]byte
		id[0] = byte(i + 1)
		id[1] = byte(numInputs)
		tx.Inputs = append(tx.Inputs, txv3.TxIn{PrevTxID: id, PrevVout: uint32(i), Sequence: 0xffffffff})
		coin := txv3.TxOut{ValueKoinu: perIn, ScriptPubKey: inSPK}
		prev[i] = coin
		trusted[OutpointID{TxID: id, Index: uint32(i)}] = coin
	}
	total := int64(numInputs) * perIn
	const fee = int64(10_000_000)
	const chgVal = int64(20_000_000)
	tx.Outputs = []txv3.TxOut{
		{ValueKoinu: chgVal, ScriptPubKey: chgSPK},
		{ValueKoinu: total - fee - chgVal, ScriptPubKey: extSPK},
	}
	env, err := New(net, tx, prev)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	for i := 0; i < numInputs; i++ {
		if err := env.SetInputOrigin(i, inOrigin); err != nil {
			t.Fatalf("SetInputOrigin(%d): %v", i, err)
		}
	}
	if err := env.SetOutputChangeOrigin(0, chgOrigin); err != nil {
		t.Fatalf("SetOutputChangeOrigin(0): %v", err)
	}
	wire, err := env.MarshalBinary()
	if err != nil {
		t.Fatalf("MarshalBinary: %v", err)
	}
	return wire, trusted, prev
}

func TestDeviceTransportAllFourAlgorithmsAndBudgetLimits(t *testing.T) {
	const netKind = address.Regtest
	extKP, err := pqc.GenerateKey(pqc.AlgMLDSA44)
	if err != nil {
		t.Fatalf("GenerateKey(ext): %v", err)
	}
	clear(extKP.PrivateKey)
	extSPK := mustP2PQHScript(t, extKP)

	// Expected maximum feasible inputs within DeviceMaxBytes (48 KiB) & DeviceMaxInputs (8)
	// for a 2-output (1 verified change + 1 external) Regtest transaction:
	//   ML-DSA-44 (0x01):        8 inputs (hits DeviceMaxInputs=8)
	//   Hybrid 0x11 (0x11):      8 inputs (hits DeviceMaxInputs=8)
	//   ML-DSA-65 (0x02):        8 inputs (hits DeviceMaxInputs=8)
	//   SLH-DSA-SHA2-128s (0x03): 6 inputs (hits DeviceMaxBytes=49152 at 7 inputs)
	cases := []struct {
		alg       pqc.AlgorithmID
		wantMaxIn int
	}{
		{pqc.AlgMLDSA44, 8},
		{pqc.AlgHybridSecp256k1MLDSA44, 8},
		{pqc.AlgMLDSA65, 8},
		{pqc.AlgSLHDSASHA2128s, 6},
	}

	for idx, tc := range cases {
		spec, err := pqc.SpecOf(tc.alg)
		if err != nil {
			t.Fatalf("SpecOf(0x%02x): %v", byte(tc.alg), err)
		}
		t.Run(spec.Name, func(t *testing.T) {
			set, inOrigin, chgOrigin, inSPK, chgSPK := setupSingleAlgMultiWallet(t, netKind, tc.alg, uint32(idx+1))

			// 1. End-to-end 1-input DPQF v1 transport exchange
			req1, trusted1, prev1 := buildDeviceTx(t, netKind, 1, inOrigin, chgOrigin, inSPK, chgSPK, extSPK)
			h, d := net.Pipe()
			defer h.Close()
			defer d.Close()

			deadline := time.Now().Add(60 * time.Second)
			done := make(chan error, 1)
			start := time.Now()
			var reviewBytes int
			go func() {
				done <- ServeDevice(d, deadline, set, trusted1, func(r DeviceReview) bool {
					reviewBytes = r.ResponseBytes
					return r.Summary.FeeKoinu == 10_000_000 && r.Summary.VerifiedChangeKoinu == 20_000_000
				})
			}()
			reply1, hostErr := ExchangeDevice(h, deadline, req1)
			devErr := <-done
			elapsed := time.Since(start)
			if hostErr != nil || devErr != nil {
				t.Fatalf("1-in exchange failed: host=%v dev=%v", hostErr, devErr)
			}
			if len(reply1) != reviewBytes {
				t.Fatalf("reply len %d != reviewed %d", len(reply1), reviewBytes)
			}
			finalEnv, err := UnmarshalBinary(reply1)
			if err != nil {
				t.Fatalf("UnmarshalBinary(reply1): %v", err)
			}
			finalTx, err := finalEnv.Finalize()
			if err != nil {
				t.Fatalf("Finalize(reply1): %v", err)
			}
			if err := txv3.VerifyAllP2PQHInputs(finalTx, prev1, netKind); err != nil {
				t.Fatalf("VerifyAllP2PQHInputs(reply1): %v", err)
			}

			// 2. Verify exact max feasible input count within 48 KiB / 8-input policy:
			//    - at wantMaxIn: passes pre-sign validation and reaches display with ResponseBytes <= DeviceMaxBytes
			//    - at wantMaxIn+1: fails with ErrBoundsExceeded BEFORE calling display
			reqMax, trustedMax, _ := buildDeviceTx(t, netKind, tc.wantMaxIn, inOrigin, chgOrigin, inSPK, chgSPK, extSPK)
			var maxReplyBytes int
			outMax, err := SignOnDevice(bytes.NewReader(reqMax), netKind, set, trustedMax, func(r DeviceReview) bool {
				maxReplyBytes = r.ResponseBytes
				return false // decline after verifying exact pre-sign budget & display reachability
			})
			if outMax != nil || !errors.Is(err, ErrDeclined) {
				t.Fatalf("at max=%d inputs expected ErrDeclined (budget OK), got err=%v", tc.wantMaxIn, err)
			}
			if maxReplyBytes <= 0 || maxReplyBytes > DeviceMaxBytes {
				t.Fatalf("maxReplyBytes=%d out of (0, %d]", maxReplyBytes, DeviceMaxBytes)
			}

			reqOver, trustedOver, _ := buildDeviceTx(t, netKind, tc.wantMaxIn+1, inOrigin, chgOrigin, inSPK, chgSPK, extSPK)
			outOver, err := SignOnDevice(bytes.NewReader(reqOver), netKind, set, trustedOver, func(DeviceReview) bool {
				t.Fatalf("oversized %d-input request unexpectedly reached display", tc.wantMaxIn+1)
				return true
			})
			if outOver != nil || !errors.Is(err, ErrBoundsExceeded) {
				t.Fatalf("at max+1=%d inputs expected ErrBoundsExceeded, got err=%v", tc.wantMaxIn+1, err)
			}

			t.Logf("profile=%s 1in_req=%dB(%d_reports/%dB_wire) 1in_reply=%dB(%d_reports/%dB_wire) elapsed=%dms max_inputs=%d max_reply=%dB(%d_reports)",
				spec.Name,
				len(req1), dpqfReportCount(len(req1)), dpqfReportCount(len(req1))*ReportSize,
				len(reply1), dpqfReportCount(len(reply1)), dpqfReportCount(len(reply1))*ReportSize,
				elapsed.Milliseconds(),
				tc.wantMaxIn, maxReplyBytes, dpqfReportCount(maxReplyBytes))
		})
	}
}

func TestDeviceTransportMixedFourAlgorithmTransaction(t *testing.T) {
	const netKind = address.Regtest
	algs := pqc.Supported()

	var sources []recovery.AccountSource
	var inOrigins, chgOrigins []KeyOrigin
	var prev []txv3.TxOut
	trusted := make(map[OutpointID]txv3.TxOut, len(algs))
	tx := &txv3.Tx{Version: txv3.Version3}

	for i, alg := range algs {
		acct := uint32(10 + i)
		plan := recovery.Plan{Network: netKind, Profile: recovery.P2PQH, Algorithm: alg, Account: acct, Counts: [3]uint32{1, 1, 1}}
		w, snap, k, err := recovery.Generate(plan)
		if err != nil {
			t.Fatalf("Generate(0x%02x): %v", byte(alg), err)
		}
		defer clear(k)
		_, recvKP, err := w.P2PQHKey(hd.ChangeExternal, 0)
		if err != nil {
			t.Fatal(err)
		}
		_, chgKP, err := w.P2PQHKey(hd.ChangeInternal, 0)
		if err != nil {
			t.Fatal(err)
		}
		w.Close()
		clear(recvKP.PrivateKey)
		clear(chgKP.PrivateKey)

		sources = append(sources, recovery.AccountSource{
			Snapshot: snap,
			Key:      k,
			State:    recovery.AccountState{Plan: plan, Next: [3]uint32{1, 1}},
		})
		fp, err := AccountFingerprint(netKind, alg, acct, recvKP.PublicKey)
		if err != nil {
			t.Fatal(err)
		}
		inO, err := OriginFromHDPath(fp, hd.Path{Network: netKind, Algorithm: alg, Account: acct, Change: hd.ChangeExternal, Index: 0})
		if err != nil {
			t.Fatal(err)
		}
		chgO, err := OriginFromHDPath(fp, hd.Path{Network: netKind, Algorithm: alg, Account: acct, Change: hd.ChangeInternal, Index: 0})
		if err != nil {
			t.Fatal(err)
		}
		inOrigins = append(inOrigins, inO)
		chgOrigins = append(chgOrigins, chgO)

		var prevID [32]byte
		prevID[0] = byte(0x50 + i)
		coin := txv3.TxOut{ValueKoinu: 100_000_000, ScriptPubKey: mustP2PQHScript(t, recvKP)}
		tx.Inputs = append(tx.Inputs, txv3.TxIn{PrevTxID: prevID, PrevVout: uint32(i), Sequence: 0xffffffff})
		tx.Outputs = append(tx.Outputs, txv3.TxOut{ValueKoinu: 15_000_000, ScriptPubKey: mustP2PQHScript(t, chgKP)})
		prev = append(prev, coin)
		trusted[OutpointID{TxID: prevID, Index: uint32(i)}] = coin
	}

	extKP, err := pqc.GenerateKey(pqc.AlgHybridSecp256k1MLDSA44)
	if err != nil {
		t.Fatal(err)
	}
	clear(extKP.PrivateKey)
	// Total in = 400M koinu, 4 verified change outputs = 60M koinu, external = 330M koinu, fee = 10M koinu
	tx.Outputs = append(tx.Outputs, txv3.TxOut{ValueKoinu: 330_000_000, ScriptPubKey: mustP2PQHScript(t, extKP)})

	blob, mkey, err := recovery.PackMulti(sources, netKind)
	if err != nil {
		t.Fatalf("PackMulti: %v", err)
	}
	defer clear(mkey)
	for _, s := range sources {
		clear(s.Snapshot)
		clear(s.Key)
	}
	set, err := recovery.RestoreMulti(blob, mkey, netKind)
	if err != nil {
		t.Fatalf("RestoreMulti: %v", err)
	}
	defer set.Close()

	env, err := New(netKind, tx, prev)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	for i := range inOrigins {
		if err := env.SetInputOrigin(i, inOrigins[i]); err != nil {
			t.Fatal(err)
		}
		if err := env.SetOutputChangeOrigin(i, chgOrigins[i]); err != nil {
			t.Fatal(err)
		}
	}
	reqWire, err := env.MarshalBinary()
	if err != nil {
		t.Fatalf("MarshalBinary: %v", err)
	}

	h, d := net.Pipe()
	defer h.Close()
	defer d.Close()

	deadline := time.Now().Add(60 * time.Second)
	done := make(chan error, 1)
	start := time.Now()
	go func() {
		done <- ServeDevice(d, deadline, set, trusted, func(r DeviceReview) bool {
			return len(r.Paths) == 4 && len(r.ChangePaths) == 4 &&
				r.Summary.FeeKoinu == 10_000_000 &&
				r.Summary.VerifiedChangeKoinu == 60_000_000 &&
				r.Summary.ExternalOutputKoinu == 330_000_000
		})
	}()
	replyWire, hostErr := ExchangeDevice(h, deadline, reqWire)
	devErr := <-done
	elapsed := time.Since(start)
	if hostErr != nil || devErr != nil {
		t.Fatalf("mixed 4-alg exchange failed: host=%v dev=%v", hostErr, devErr)
	}

	finalEnv, err := UnmarshalBinary(replyWire)
	if err != nil {
		t.Fatalf("UnmarshalBinary: %v", err)
	}
	finalTx, err := finalEnv.Finalize()
	if err != nil {
		t.Fatalf("Finalize: %v", err)
	}
	if err := txv3.VerifyAllP2PQHInputs(finalTx, prev, netKind); err != nil {
		t.Fatalf("VerifyAllP2PQHInputs: %v", err)
	}
	t.Logf("mixed_4alg req=%dB(%d_reports/%dB_wire) reply=%dB(%d_reports/%dB_wire) elapsed=%dms",
		len(reqWire), dpqfReportCount(len(reqWire)), dpqfReportCount(len(reqWire))*ReportSize,
		len(replyWire), dpqfReportCount(len(replyWire)), dpqfReportCount(len(replyWire))*ReportSize,
		elapsed.Milliseconds())

	// Also verify the exact 4-algorithm mixed transaction over the authenticated
	// TLS 1.3 (X25519MLKEM768) + ML-DSA-44 exporter-bound device link.
	id, pin, err := NewSimulatorIdentity()
	if err != nil {
		t.Fatalf("NewSimulatorIdentity: %v", err)
	}
	defer id.Close()

	ah, ad := net.Pipe()
	authDeadline := time.Now().Add(60 * time.Second)
	authDone := make(chan error, 1)
	go func() {
		authDone <- id.ServeAuthenticated(ad, authDeadline, set, trusted, func(r DeviceReview) bool {
			return len(r.Paths) == 4 && len(r.ChangePaths) == 4 &&
				r.Summary.FeeKoinu == 10_000_000 &&
				r.Summary.VerifiedChangeKoinu == 60_000_000 &&
				r.Summary.ExternalOutputKoinu == 330_000_000
		})
	}()
	authReply, authHostErr := ExchangeAuthenticated(ah, authDeadline, pin, reqWire)
	authDevErr := <-authDone
	if authHostErr != nil || authDevErr != nil {
		t.Fatalf("authenticated mixed 4-alg exchange failed: host=%v dev=%v", authHostErr, authDevErr)
	}
	if len(authReply) != len(replyWire) {
		t.Fatalf("authenticated reply len=%d, want %d", len(authReply), len(replyWire))
	}
	authEnv, err := UnmarshalBinary(authReply)
	if err != nil {
		t.Fatalf("UnmarshalBinary(auth): %v", err)
	}
	authTx, err := authEnv.Finalize()
	if err != nil {
		t.Fatalf("Finalize(auth): %v", err)
	}
	if err := txv3.VerifyAllP2PQHInputs(authTx, prev, netKind); err != nil {
		t.Fatalf("VerifyAllP2PQHInputs(auth): %v", err)
	}

	// Tampered ML-DSA-44 pin must be rejected before transaction display/confirmation.
	badPin := DevicePin{
		CertificateDER: bytes.Clone(pin.CertificateDER),
		MLDSA44:        bytes.Clone(pin.MLDSA44),
	}
	badPin.MLDSA44[0] ^= 0x01
	bh, bd := net.Pipe()
	badDone := make(chan error, 1)
	confirmCalled := false
	go func() {
		badDone <- id.ServeAuthenticated(bd, time.Now().Add(15*time.Second), set, trusted, func(DeviceReview) bool {
			confirmCalled = true
			return true
		})
	}()
	badReply, badHostErr := ExchangeAuthenticated(bh, time.Now().Add(15*time.Second), badPin, reqWire)
	<-badDone
	if !errors.Is(badHostErr, ErrAuthentication) || badReply != nil || confirmCalled {
		t.Fatalf("tampered pin: err=%v reply=%d confirmCalled=%v, want ErrAuthentication before confirm", badHostErr, len(badReply), confirmCalled)
	}
}
