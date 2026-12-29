package address

import (
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"strings"
	"testing"
)

// Public program bytes and addresses from dogecoin/dogecoin discussion
// 4139, section 10 (original OP_2 draft). They are encoding fixtures only.
// Never route the draft's algorithm IDs or untagged commitments through
// the local P2PQH registry. The later OP_3 suggestion has no pinned vectors.
func TestDIP360AddressBoundary(t *testing.T) {
	for _, v := range []struct {
		program   string
		addresses []string
	}{
		{"25fbb760f0c460049d51c40ecdf5bea991c0c0aae26a4e9521b50025700ff6c5", []string{"doge1zyhamwc8sc3sqf823cs8vmad74xgups92uf4ya9fpk5qz2uq07mzsf0a2u9", "dogepq1zyhamwc8sc3sqf823cs8vmad74xgups92uf4ya9fpk5qz2uq07mzs8s3kgf", "tdge1zyhamwc8sc3sqf823cs8vmad74xgups92uf4ya9fpk5qz2uq07mzskpj9kf"}},
		{"3cea1c8fb8815b13cc24bb320c9b7887ad2a0c76c96bb249720f7c550924d4e6", []string{"doge1z8n4peracs9d38npyhveqexmcs7kj5rrke94myjtjpa792zfy6nnqcrnc4u", "dogepq1z8n4peracs9d38npyhveqexmcs7kj5rrke94myjtjpa792zfy6nnqkulyps", "tdge1z8n4peracs9d38npyhveqexmcs7kj5rrke94myjtjpa792zfy6nnq8duhls"}},
	} {
		program, err := hex.DecodeString(v.program)
		if err != nil || len(program) != 32 {
			t.Fatal("bad program fixture")
		}
		words, err := convertBits(program, 8, 5, true)
		if err != nil {
			t.Fatal(err)
		}
		for i, hrp := range []string{"doge", "dogepq", "tdge"} {
			got, err := bech32mEncode(hrp, append([]byte{2}, words...))
			if err != nil || got != v.addresses[i] {
				t.Fatalf("witness v2 mismatch for %s: %v", hrp, err)
			}
			if _, err := DecodeP2PQH(got); err == nil {
				t.Fatal("accepted foreign address")
			}
		}
		// A valid local checksum and HRP must not make either witness
		// encoding acceptable to the production wallet.
		for _, version := range []byte{2, 3} {
			foreign, err := bech32mEncode(string(Regtest), append([]byte{version}, words...))
			if err != nil {
				t.Fatal(err)
			}
			if _, err := DecodeP2PQH(foreign); err == nil || errors.Is(err, ErrInvalidChecksum) {
				t.Fatalf("wrong payload handling: %v", err)
			}
		}
	}
}

// Local Regtest encodings for the two public program byte strings above.
func TestDIP360Regtest(t *testing.T) {
	var rows []struct {
		Program, Address string
		Version          byte
	}
	b, err := os.ReadFile("../../vectors/dip360_regtest.json")
	if err != nil || json.Unmarshal(b, &rows) != nil || len(rows) != 4 {
		t.Fatal("bad address vectors")
	}
	for _, row := range rows {
		v, a := row.Version, row.Address
		raw, err := hex.DecodeString(row.Program)
		if err != nil || len(raw) != 32 {
			t.Fatal("bad program")
		}
		p := [32]byte(raw)
		got, err := EncodeDIP360Regtest(v, p)
		if err != nil || got != a {
			t.Fatal("address mismatch")
		}
		for _, s := range []string{a, strings.ToUpper(a)} {
			if d, e := DecodeDIP360Regtest(s, v); e != nil || d != p {
				t.Fatal("round trip failed")
			}
		}
		if _, err := DecodeP2PQH(a); err == nil {
			t.Fatal("cross-registry decode")
		}
		if _, err := DecodeDIP360Regtest(a, 5-v); err == nil {
			t.Fatal("cross-version decode")
		}
		_, words, _ := bech32mDecode(a)
		foreign, _ := bech32mEncode("rdq", words)
		zero, _ := bech32mEncode("rdpq", append([]byte{v}, make([]byte, 52)...))
		short, _ := bech32mEncode("rdpq", words[:52])
		words[52] |= 1
		padding, _ := bech32mEncode("rdpq", words)
		for _, bad := range []string{foreign, short, zero, padding, "R" + a[1:], a[:63] + map[bool]string{true: "p", false: "q"}[a[63] == 'q']} {
			if _, err := DecodeDIP360Regtest(bad, v); err == nil {
				t.Fatal("accepted invalid native address")
			}
		}
	}
	if _, err := EncodeDIP360Regtest(3, [32]byte{}); err == nil {
		t.Fatal("zero commitment")
	}
	if _, err := EncodeDIP360Regtest(4, [32]byte{1}); err == nil {
		t.Fatal("unknown version")
	}
}
