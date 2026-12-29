package message

import (
	"testing"

	"github.com/dogecoinpq/dogecoin-pq/pkg/address"
	"github.com/dogecoinpq/dogecoin-pq/pkg/pqc"
)

func FuzzVerifyProof(f *testing.F) {
	kp, err := pqc.GenerateKey(pqc.AlgMLDSA44)
	if err == nil {
		if addr, err := address.EncodeP2PQH(address.Regtest, kp.Algorithm, kp.PublicKey); err == nil {
			msg := []byte("dogecoin-pq fuzz message")
			if proof, err := Sign(address.Regtest, addr, msg, kp); err == nil {
				f.Add(string(address.Regtest), addr, msg, proof)
				bad := append([]byte(nil), proof...)
				bad[len(bad)-1] ^= 0x01
				f.Add(string(address.Regtest), addr, msg, bad)
			}
		}
	}
	f.Add("dq", "", []byte{}, []byte{})
	f.Add("rdq", "rdq1invalid", []byte("hi"), []byte("DPQM\x01\x01"))

	f.Fuzz(func(t *testing.T, netStr, addr string, msg, proof []byte) {
		if len(netStr) > 16 || len(addr) > 128 || len(msg) > MaxMessageBytes+64 || len(proof) > MaxProofBytes+64 {
			return
		}
		net := address.Network(netStr)
		if err := Verify(net, addr, msg, proof); err != nil {
			return
		}
		// Any accepted proof must reject a single-bit flip in either message or proof.
		mutMsg := append([]byte(nil), msg...)
		mutMsg[0] ^= 0x01
		if err := Verify(net, addr, mutMsg, proof); err == nil {
			t.Fatalf("Verify accepted bit-flipped message")
		}
		mutProof := append([]byte(nil), proof...)
		mutProof[len(mutProof)-1] ^= 0x01
		if err := Verify(net, addr, msg, mutProof); err == nil {
			t.Fatalf("Verify accepted bit-flipped proof")
		}
	})
}
