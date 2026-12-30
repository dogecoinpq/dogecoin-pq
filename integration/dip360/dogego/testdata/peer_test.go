package interop

import (
	"bytes"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/json"
	"io"
	"net"
	"os"
	"strconv"
	"testing"
	"time"

	"dogego/consensus"
	"dogego/wire"
)

type anchor struct{ ID, Checksum [32]byte }

const v3Witness = 1<<25 | 8

func compatible(services uint64) bool {
	return services&(7<<24|8) == v3Witness
}

func TestPeerProfiles(t *testing.T) {
	for _, s := range []uint64{1, 9, 1 << 25, 1<<24 | 8, v3Witness | 1<<24, v3Witness | 1<<26} {
		if compatible(s) {
			t.Fatal("incompatible services", s)
		}
	}
	if !compatible(v3Witness | 1) {
		t.Fatal("missing v3 support")
	}
}

// Exactly two transactions in this test block. The coinbase witness
// leaf is zero and the last matching commitment output wins, as in Core.
func committed(cb, spend *wire.Tx) bool {
	if !consensus.IsCoinbaseTx(cb) || !spend.HasWitness() {
		return false
	}
	w := cb.Vin[0].Witness
	if len(w) != 1 || len(w[0]) != 32 {
		return false
	}
	root := wire.HashPair([32]byte{}, spend.WTxHash())
	expected := wire.HashPair(root, [32]byte(w[0]))
	for i := len(cb.Vout) - 1; i >= 0; i-- {
		script := cb.Vout[i].PkScript
		if len(script) >= 38 && bytes.HasPrefix(script, []byte{0x6a, 0x24, 0xaa, 0x21, 0xa9, 0xed}) {
			return subtle.ConstantTimeCompare(script[6:38], expected[:]) == 1
		}
	}
	return false
}

// This entrypoint is invoked by the local Regtest harness. No RPC access,
// private keys, arbitrary hosts, seed discovery or persistent chain state.
func TestDogeGoPeer(t *testing.T) {
	if os.Getenv("DIP360_TEST_PEER") != "1" {
		t.Skip("requires Core harness")
	}
	var req struct {
		Port    uint16
		Spend   []byte
		Funding anchor
		Mined   *anchor
	}
	if err := json.NewDecoder(io.LimitReader(os.Stdin, 128<<10)).Decode(&req); err != nil || req.Port == 0 {
		t.Fatal("peer input", err)
	}
	conn, err := net.DialTimeout("tcp4", "127.0.0.1:"+strconv.Itoa(int(req.Port)), 3*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if err := conn.SetDeadline(time.Now().Add(20 * time.Second)); err != nil {
		t.Fatal(err)
	}
	send := func(cmd string, data []byte) {
		t.Helper()
		if err := wire.WriteMessage(conn, regMagic, cmd, data); err != nil {
			t.Fatal(cmd, err)
		}
	}
	receive := func(want string) []byte {
		t.Helper()
		for i := 0; i < 64; i++ {
			cmd, b, err := wire.ReadMessageMax(conn, regMagic, 1<<20)
			if err != nil {
				t.Fatal("waiting for", want, err)
			}
			if cmd == want {
				return b
			}
			switch cmd {
			case "ping":
				send("pong", b)
			case "reject", "notfound", "version", "verack":
				t.Fatal("unexpected", cmd, "waiting for", want)
			}
		}
		t.Fatal("message limit", want)
		return nil
	}
	inventory := func(cmd string, kind uint32, id [32]byte) {
		b, err := wire.EncodeInvPayload([]wire.InvEntry{{Type: kind, Hash: id}})
		if err != nil {
			t.Fatal(err)
		}
		send(cmd, b)
	}
	send("version", wire.BuildVersionPayload(70015, v3Witness, net.IPv4(127, 0, 0, 1), req.Port, uint64(time.Now().UnixNano()), "/DIP360Regtest:0.1/", 0, true))
	version, err := wire.ParseVersionPayload(receive("version"))
	if err != nil || version.ProtocolVersion < 70015 || !compatible(version.Services) {
		t.Fatal("profile mismatch", err)
	}
	send("verack", nil)
	if len(receive("verack")) != 0 {
		t.Fatal("verack")
	}
	block := func(a anchor) *wire.ParsedBlock {
		inventory("getdata", wire.InvTypeWitnessBlock, a.ID)
		raw := receive("block")
		sum := sha256.Sum256(raw)
		if subtle.ConstantTimeCompare(sum[:], a.Checksum[:]) != 1 {
			t.Fatal("block differs from Core RPC bytes")
		}
		pb, err := wire.ParseBlock(raw)
		if err != nil {
			t.Fatal("block parse", err)
		}
		if err := wire.ValidateParsedBlock(pb, a.ID); err != nil {
			t.Fatal("header or Merkle root", err)
		}
		if pb.Aux == nil || len(pb.Txs) != 2 || !consensus.IsCoinbaseTx(pb.Txs[0]) {
			t.Fatal("unexpected AuxPoW block")
		}
		return pb
	}
	funding := block(req.Funding)
	parent := funding.Txs[1]
	view := make(map[[36]byte]wire.TxOut)
	for i, out := range parent.Vout {
		in := wire.TxIn{PrevHash: parent.TxHash(), PrevIdx: uint32(i)}
		view[[36]byte(point(&in))] = out
	}
	verify := func(tx *wire.Tx) {
		got, err := consensus.CheckDIP360Regtest(regMagic, tx, view)
		if err != nil || got.Units != 8 || got.Fee != 200000000 {
			t.Fatal("witness verification", got, err)
		}
	}
	if req.Mined != nil {
		mined := block(*req.Mined)
		raw, err := mined.Txs[1].Serialize()
		if err != nil || !bytes.Equal(raw, req.Spend) || mined.Header.PrevBlock != req.Funding.ID {
			t.Fatal("unexpected confirmed spend or parent")
		}
		verify(mined.Txs[1])
		cb, child := mined.Txs[0], mined.Txs[1]
		if !committed(cb, child) {
			t.Fatal("missing or mismatched witness commitment")
		}
		// Change only the reserved value. The legacy txid tree cannot see it.
		cb.Vin[0].Witness[0][0] ^= 1
		if committed(cb, child) {
			t.Fatal("accepted changed witness nonce")
		}
		cb.Vin[0].Witness[0][0] ^= 1
		child.Vin[0].Witness[0][0] ^= 1
		if committed(cb, child) {
			t.Fatal("accepted changed witness")
		}
		t.Log("DogeGo verified confirmed witness and coinbase commitment, rejected nonce and witness mutations")
		return
	}
	tx, err := roundTrip(req.Spend)
	if err != nil {
		t.Fatal(err)
	}
	verify(tx)
	inventory("inv", wire.InvTypeTx, tx.TxHash())
	entries, err := wire.DecodeInvPayload(receive("getdata"))
	if err != nil || len(entries) != 1 || entries[0].Type != wire.InvTypeWitnessTx || entries[0].Hash != tx.TxHash() {
		t.Fatal("expected exact witness request", err)
	}
	payload, err := tx.Serialize()
	if err != nil {
		t.Fatal(err)
	}
	send("tx", payload)
	nonce := []byte("DIP360v3")
	send("ping", nonce)
	if !bytes.Equal(receive("pong"), nonce) {
		t.Fatal("ping barrier")
	}
	t.Log("DogeGo verified funding and sent witness over P2P")
}
