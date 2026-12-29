package interop

import (
	"bytes"
	"testing"

	"dogego/consensus"
	"dogego/wire"
)

var regMagic = [4]byte{0xfa, 0xbf, 0xb5, 0xda}

func fixture(t testing.TB) (*wire.Tx, map[[36]byte]wire.TxOut) {
	t.Helper()
	var v vector
	load(t, "dip360_interop.json", &v)
	tx, err := roundTrip(decode(t, v.Raw))
	if err != nil || len(tx.Vin) != 2 || len(v.Prev) != 2 {
		t.Fatal("invalid fixture", err)
	}
	view := make(map[[36]byte]wire.TxOut)
	for _, p := range v.Prev {
		pt := decode(t, p.Point)
		if len(pt) != 36 {
			t.Fatal("outpoint")
		}
		view[[36]byte(pt)] = wire.TxOut{Value: p.Amount, PkScript: decode(t, p.Program)}
	}
	return tx, view
}

func TestDogeGoRegtest(t *testing.T) {
	tx, view := fixture(t)
	raw, _ := tx.Serialize()
	check := func() {
		result, err := consensus.CheckDIP360Regtest(regMagic, tx, view)
		if err != nil || result.Fee != 100 || result.Units != 8 {
			t.Fatal(result, err)
		}
	}
	check()
	after, _ := tx.Serialize()
	if !bytes.Equal(raw, after) || consensus.CheckTransaction(tx, true) == nil {
		t.Fatal("changed transaction or upstream behavior")
	}
	reject := func(t *testing.T, magic [4]byte) {
		t.Helper()
		if got, err := consensus.CheckDIP360Regtest(magic, tx, view); err == nil || got != (consensus.DIP360Result{}) {
			t.Fatal("accepted invalid data", got, err)
		}
	}
	reject(t, [4]byte{0xc0, 0xc0, 0xc0, 0xc0})
	reject(t, [4]byte{0xfc, 0xc1, 0xb7, 0xdc})
	for _, tc := range []struct {
		name   string
		mutate func(*wire.TxIn, *wire.TxOut)
	}{
		{"signature", func(in *wire.TxIn, c *wire.TxOut) { in.Witness[0][0] ^= 1 }},
		{"length", func(in *wire.TxIn, c *wire.TxOut) { in.Witness[0] = in.Witness[0][:1] }},
		{"key", func(in *wire.TxIn, c *wire.TxOut) { in.Witness[1][0] ^= 1 }},
		{"key-length", func(in *wire.TxIn, c *wire.TxOut) { in.Witness[1] = nil }},
		{"algorithm", func(in *wire.TxIn, c *wire.TxOut) { in.Witness[2][0] = 3 }},
		{"scope", func(in *wire.TxIn, c *wire.TxOut) { s := in.Witness[0]; s[len(s)-1] = 0x81 }},
		{"script", func(in *wire.TxIn, c *wire.TxOut) { in.Script = []byte{0} }},
		{"missing", func(in *wire.TxIn, c *wire.TxOut) { in.Witness = nil }},
		{"amount", func(in *wire.TxIn, c *wire.TxOut) { c.Value++ }},
		{"range", func(in *wire.TxIn, c *wire.TxOut) { c.Value = consensus.MaxMoney }},
		{"profile", func(in *wire.TxIn, c *wire.TxOut) { c.PkScript[0] = 0x52 }},
		{"commitment", func(in *wire.TxIn, c *wire.TxOut) { c.PkScript[4] ^= 1 }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			for i := 0; i < 2; i++ {
				tx, view = fixture(t)
				in := &tx.Vin[i]
				pt := [36]byte(point(in))
				c := view[pt]
				tc.mutate(in, &c)
				view[pt] = c
				reject(t, regMagic)
			}
		})
	}
	tx, view = fixture(t)
	delete(view, [36]byte(point(&tx.Vin[0])))
	reject(t, regMagic)
	tx, view = fixture(t)
	tx.Vin[1] = tx.Vin[0]
	reject(t, regMagic)
	tx, view = fixture(t)
	tx.Vout[0].Value = 202
	reject(t, regMagic)
	tx, view = fixture(t)
	tx.Vout[0].Value = -1
	reject(t, regMagic)
	tx, view = fixture(t)
	tx.LockTime++
	reject(t, regMagic)
	tx, view = fixture(t)
	tx.Vin[0].Witness = nil
	tx.Vin[1].Witness = nil
	reject(t, regMagic)
}

func TestDogeGoProfileBounds(t *testing.T) {
	for _, name := range []string{"nine-inputs", "version", "null-outpoint"} {
		t.Run(name, func(t *testing.T) {
			tx, view := fixture(t)
			in := tx.Vin[0]
			c := view[[36]byte(point(&in))]
			want := "DIP360 regtest profile"
			switch name {
			case "nine-inputs":
				// 27 units, within the unit ceiling. Only the input cap should fire.
				tx.Vin = nil
				for i := uint32(0); i < 9; i++ {
					in.PrevIdx = i
					view[[36]byte(point(&in))] = c
					tx.Vin = append(tx.Vin, in)
				}
			case "version":
				tx.Version = 3
			case "null-outpoint":
				in.PrevHash = [32]byte{}
				in.PrevIdx = ^uint32(0)
				tx.Vin = []wire.TxIn{in}
				view[[36]byte(point(&in))] = c
				want = "DIP360 envelope"
			}
			if got, err := consensus.CheckDIP360Regtest(regMagic, tx, view); err == nil || err.Error() != want || got != (consensus.DIP360Result{}) {
				t.Fatal(got, err)
			}
		})
	}
}

// Six otherwise well-formed ML-DSA-87 witnesses cost 30. Their outpoints
// are distinct. Fail on the 28-unit limit before attempting any signatures.
func TestDogeGoUnitLimit(t *testing.T) {
	tx, view := fixture(t)
	in := tx.Vin[1]
	coin := view[[36]byte(point(&in))]
	tx.Vin = nil
	for i := uint32(0); i < 6; i++ {
		in.PrevIdx = i
		view[[36]byte(point(&in))] = coin
		tx.Vin = append(tx.Vin, in)
	}
	if got, err := consensus.CheckDIP360Regtest(regMagic, tx, view); err == nil || err.Error() != "DIP360 unit limit" || got != (consensus.DIP360Result{}) {
		t.Fatal(got, err)
	}
}

func BenchmarkDogeGoDecodedVerify(b *testing.B) {
	tx, view := fixture(b)
	b.ReportAllocs()
	verify := func() {
		got, err := consensus.CheckDIP360Regtest(regMagic, tx, view)
		if err != nil || got.Fee != 100 || got.Units != 8 {
			b.Fatal(got, err)
		}
	}
	verify()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		verify()
	}
}
