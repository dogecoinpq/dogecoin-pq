package hd

import (
	"bytes"
	"encoding/hex"
	"testing"

	"github.com/dogecoinpq/dogecoin-pq/pkg/address"
	"github.com/dogecoinpq/dogecoin-pq/pkg/pqc"
	"github.com/dogecoinpq/dogecoin-pq/pkg/txv3"
)

func FuzzUnmarshalManifest(f *testing.F) {
	seed := bytes.Repeat([]byte{0x42}, 32)
	master, err := NewMaster(seed)
	if err == nil {
		defer master.Zeroize()
		fp, _ := master.Fingerprint()
		p := Path{Network: address.Regtest, Algorithm: pqc.AlgMLDSA44, Account: 0, Change: ChangeExternal, Index: 0}
		addr, kp, err := master.DeriveP2PQHAddress(p)
		if err == nil {
			pkHash, _ := address.PubKeyHash(kp.Algorithm, kp.PublicKey)
			spk, _ := txv3.P2PQHScriptPubKey(kp.Algorithm, pkHash)
			m := &BackupManifest{
				Schema:               ManifestSchema,
				Version:              ManifestVersion,
				Network:              address.Regtest,
				MasterFingerprintHex: hex.EncodeToString(fp[:]),
				DiscoveryBounds: DiscoveryBounds{
					MaxAccountGap: 2,
					MaxAddressGap: 20,
					MaxChangeGap:  10,
				},
				Accounts: []AccountDescriptor{{
					Algorithm: pqc.AlgMLDSA44,
					Account:   0,
					Change:    ChangeExternal,
				}},
				Entries: []ManifestEntry{{
					Label:             "fuzz-seed",
					Kind:              EntryKindP2PQH,
					Path:              &p,
					ExpectedAddress:   addr,
					ExpectedOutputHex: hex.EncodeToString(spk),
				}},
			}
			if raw, err := MarshalManifest(m); err == nil {
				f.Add(raw)
			}
		}
	}
	f.Add([]byte(`{"schema":"dogecoin-pq/hd-backup-manifest/v1","private_key":"nope"}`))
	f.Add([]byte(`{}`))
	f.Add([]byte{})

	f.Fuzz(func(t *testing.T, raw []byte) {
		if len(raw) > MaxManifestBytes+1024 {
			return
		}
		m, err := UnmarshalManifest(raw)
		if err != nil {
			return
		}
		reencoded, err := MarshalManifest(m)
		if err != nil {
			t.Fatalf("MarshalManifest failed on unmarshaled manifest: %v", err)
		}
		m2, err := UnmarshalManifest(reencoded)
		if err != nil {
			t.Fatalf("re-UnmarshalManifest failed: %v", err)
		}
		reencoded2, err := MarshalManifest(m2)
		if err != nil {
			t.Fatalf("second MarshalManifest failed: %v", err)
		}
		if !bytes.Equal(reencoded, reencoded2) {
			t.Fatalf("manifest round-trip not idempotent")
		}
	})
}
