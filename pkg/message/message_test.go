package message

import (
	"bytes"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"os"
	"strings"
	"testing"

	"github.com/dogecoinpq/dogecoin-pq/pkg/address"
	"github.com/dogecoinpq/dogecoin-pq/pkg/pqc"
)

func TestMessageProof(t *testing.T) {
	for _, alg := range pqc.Supported() {
		spec, err := pqc.SpecOf(alg)
		if err != nil {
			t.Fatal(err)
		}
		t.Run(spec.Name, func(t *testing.T) {
			kp, err := pqc.GenerateKey(alg)
			if err != nil {
				t.Fatal(err)
			}
			defer clear(kp.PrivateKey)
			net := address.Regtest
			addr, err := address.EncodeP2PQH(net, alg, kp.PublicKey)
			if err != nil {
				t.Fatal(err)
			}
			msg := []byte("test\x00🐕\n")
			proof, err := Sign(net, addr, msg, kp)
			if err != nil {
				t.Fatal(err)
			}
			if err := Verify(net, strings.ToUpper(addr), msg, proof); err != nil {
				t.Fatal(err)
			}
			if len(proof) != 6+spec.PubKeyBytes+spec.SigBytes {
				t.Fatal("wire length")
			}
			_, framed, err := transcript(net, addr, msg)
			if err != nil {
				t.Fatal(err)
			}
			if ok, _ := pqc.Verify(alg, kp.PublicKey, framed, proof[6+spec.PubKeyBytes:], nil); ok {
				t.Fatal("default context")
			}
			other, err := address.EncodeP2PQH(address.Testnet, alg, kp.PublicKey)
			if err != nil {
				t.Fatal(err)
			}
			if Verify(address.Testnet, other, msg, proof) == nil || Verify(address.Mainnet, addr, msg, proof) == nil ||
				Verify(net, addr, msg[:len(msg)-1], proof) == nil || Verify(net, addr, msg, proof[:len(proof)-1]) == nil ||
				Verify(net, addr, msg, append(bytes.Clone(proof), 0)) == nil {
				t.Fatal("changed statement accepted")
			}
			for _, i := range []int{0, 4, 5, 6, 6 + spec.PubKeyBytes, len(proof) - 1} {
				bad := bytes.Clone(proof)
				bad[i] ^= 1
				if Verify(net, addr, msg, bad) == nil {
					t.Fatalf("accepted byte change %d", i)
				}
			}
		})
	}
}

func TestMessageBoundaries(t *testing.T) {
	k, err := pqc.GenerateKey(pqc.AlgMLDSA44)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(k.PrivateKey)
	addr, err := address.EncodeP2PQH(address.Mainnet, k.Algorithm, k.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	b := make([]byte, MaxMessageBytes)
	proof, err := Sign(address.Mainnet, addr, b, k)
	if err != nil || Verify(address.Mainnet, addr, b, proof) != nil {
		t.Fatal("max length")
	}
	for _, m := range [][]byte{nil, append(b, 0)} {
		if _, err := Sign(address.Mainnet, addr, m, k); err == nil {
			t.Fatal("length")
		}
	}
	if _, err := Sign(address.Mainnet, addr, b, nil); err == nil {
		t.Fatal("nil signer")
	}
	if _, err := Sign(address.Mainnet, "DDogepartyxxxxxxxxxxxxxxxxxxw1dfzr", b, k); err == nil {
		t.Fatal("legacy address")
	}
	other, err := pqc.GenerateKey(k.Algorithm)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(other.PrivateKey)
	if _, err := Sign(address.Mainnet, addr, b, other); err == nil {
		t.Fatal("wrong signer")
	}
	other.PublicKey = k.PublicKey
	if raw, err := Sign(address.Mainnet, addr, b, other); err == nil || raw != nil {
		t.Fatal("mismatched key halves")
	}
}

func TestMessageVector(t *testing.T) {
	var v struct {
		Network    address.Network
		Address    string
		Message    string `json:"message_hex"`
		Proof      string `json:"proof_base64"`
		Transcript string `json:"transcript_hex"`
	}
	data, err := os.ReadFile("../../vectors/message_v1.json")
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(data, &v); err != nil {
		t.Fatal(err)
	}
	m, err := hex.DecodeString(v.Message)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := base64.StdEncoding.Strict().DecodeString(v.Proof)
	if err != nil {
		t.Fatal(err)
	}
	_, framed, err := transcript(v.Network, v.Address, m)
	if err != nil || hex.EncodeToString(framed) != v.Transcript {
		t.Fatal("transcript mismatch")
	}
	if err := Verify(v.Network, v.Address, m, raw); err != nil {
		t.Fatal(err)
	}
}
