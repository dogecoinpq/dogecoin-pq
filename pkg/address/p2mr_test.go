package address

import (
	"strings"
	"testing"
)

func TestP2MRRegtest(t *testing.T) {
	const sample = "dcrt1zvcal38j650j88z262qcaz9nzg23xtxzfa9l5sj05vfcw4kd9dp4qd0epme"
	root, err := DecodeP2MRRegtest(strings.ToUpper(sample))
	if err != nil {
		t.Fatal(err)
	}
	if got, e := EncodeP2MRRegtest(root); e != nil || got != sample {
		t.Fatal(got, e)
	}
	_, words, _ := bech32mDecode(sample)
	wrong := func(hrp string, version, last byte) string {
		w := append([]byte(nil), words...)
		w[0] = version
		w[len(w)-1] |= last
		addr, err := bech32mEncode(hrp, w)
		if err != nil {
			t.Fatal(err)
		}
		return addr
	}
	short, _ := bech32mEncode("dcrt", words[:52])
	for _, s := range []string{sample[:len(sample)-1] + "q", "D" + sample[1:], short,
		wrong("dcrt", 3, 0), wrong("dcrt", 2, 1), wrong("rdpq", 2, 0), wrong("doge", 2, 0), wrong("tdge", 2, 0), wrong("dq", 2, 0), wrong("tdq", 2, 0)} {
		if _, e := DecodeP2MRRegtest(s); e == nil {
			t.Fatal("accepted invalid or foreign address")
		}
	}
	if _, e := DecodeDIP360Regtest(sample, 2); e == nil {
		t.Fatal("DIP-360 accepted foreign HRP")
	}
	if _, e := DecodeP2PQH(sample); e == nil {
		t.Fatal("local profile accepted foreign HRP")
	}
}
