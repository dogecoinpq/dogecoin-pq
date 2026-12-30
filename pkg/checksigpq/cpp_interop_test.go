package checksigpq

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/cloudflare/circl/sign/mldsa/mldsa44"
	"github.com/cloudflare/circl/sign/mldsa/mldsa87"
	"github.com/cloudflare/circl/sign/slhdsa"
	"golang.org/x/crypto/ripemd160"
)

func compileCppCheckSigPQVerifier(t *testing.T) string {
	t.Helper()
	strict := os.Getenv("DOGEPQ_CPP_CHECKSIGPQ") == "1"

	var cflags, libs []string
	if exec.Command("pkg-config", "--atleast-version=3.5", "libcrypto").Run() == nil {
		if out, err := exec.Command("pkg-config", "--cflags", "libcrypto").Output(); err == nil {
			cflags = append(cflags, strings.Fields(string(out))...)
		}
		if out, err := exec.Command("pkg-config", "--libs", "libcrypto").Output(); err == nil {
			libs = append(libs, strings.Fields(string(out))...)
		}
	} else {
		// Check standard Homebrew OpenSSL 3.5+ locations on macOS.
		found := false
		for _, prefix := range []string{"/opt/homebrew/opt/openssl@3", "/usr/local/opt/openssl@3"} {
			opensslBin := filepath.Join(prefix, "bin", "openssl")
			out, err := exec.Command(opensslBin, "version").Output()
			if err != nil {
				continue
			}
			fields := strings.Fields(string(out))
			if len(fields) >= 2 && (strings.HasPrefix(fields[1], "3.5.") || strings.HasPrefix(fields[1], "3.6.") || strings.HasPrefix(fields[1], "3.7.") || strings.HasPrefix(fields[1], "4.")) {
				cflags = append(cflags, "-I"+filepath.Join(prefix, "include"))
				libs = append(libs, "-L"+filepath.Join(prefix, "lib"), "-Wl,-rpath,"+filepath.Join(prefix, "lib"), "-lcrypto")
				found = true
				break
			}
		}
		if !found {
			if strict {
				t.Fatal("DOGEPQ_CPP_CHECKSIGPQ=1 set, but OpenSSL 3.5+ headers/libs were not found")
			}
			t.Skip("OpenSSL 3.5+ not detected; skipping independent C++17 checksigpq verifier test")
		}
	}

	cxx := "c++"
	if _, err := exec.LookPath(cxx); err != nil {
		if strict {
			t.Fatalf("C++ compiler %q not found: %v", cxx, err)
		}
		t.Skipf("C++ compiler %q not available", cxx)
	}

	src := filepath.Join("..", "..", "tools", "checksigpq_verify.cpp")
	bin := filepath.Join(t.TempDir(), "checksigpq_verify")
	args := []string{"-std=c++17", "-O2", "-Wall", "-Wextra", "-Werror", src, "-o", bin}
	args = append(args, cflags...)
	args = append(args, libs...)
	if out, err := exec.Command(cxx, args...).CombinedOutput(); err != nil {
		t.Fatalf("compile checksigpq_verify.cpp failed: %v\n%s", err, string(out))
	}
	return bin
}

func runCppVerifySig(bin, commitmentHex, digestHex, pubkeyHex, sigHex string) int {
	cmd := exec.Command(bin, "--verify-sig")
	cmd.Stdin = strings.NewReader(fmt.Sprintf("%s\n%s\n%s\n%s\n", commitmentHex, digestHex, pubkeyHex, sigHex))
	err := cmd.Run()
	if err == nil {
		return 0
	}
	if exitErr, ok := err.(*exec.ExitError); ok {
		return exitErr.ExitCode()
	}
	return -1
}

func runCppVerifyInput(bin string, index int, raw []byte, prev []Prevout) int {
	var sb strings.Builder
	fmt.Fprintf(&sb, "%d\n%s\n%d\n", index, hex.EncodeToString(raw), len(prev))
	for _, p := range prev {
		fmt.Fprintf(&sb, "%d %s\n", p.Koinu, hex.EncodeToString(p.ScriptPubKey))
	}
	cmd := exec.Command(bin, "--verify-input")
	cmd.Stdin = strings.NewReader(sb.String())
	err := cmd.Run()
	if err == nil {
		return 0
	}
	if exitErr, ok := err.(*exec.ExitError); ok {
		return exitErr.ExitCode()
	}
	return -1
}

func cppBuildBareScript(t *testing.T, id draftID, commitment []byte) []byte {
	t.Helper()
	keySize, sigSize, err := sizes(id)
	if err != nil {
		t.Fatalf("sizes(0x%02x): %v", byte(id), err)
	}
	items := 1 + (keySize+519)/520 + (sigSize+1+519)/520
	script := make([]byte, 0, 36+items/2+2)
	script = append(script, 33)
	script = append(script, commitment...)
	script = append(script, 0xb8)
	script = append(script, bytes.Repeat([]byte{0x6d}, items/2)...)
	if items%2 == 1 {
		script = append(script, 0x75)
	}
	script = append(script, 0x51)
	return script
}

func cppBuildP2SH(redeem []byte) []byte {
	sum := sha256.Sum256(redeem)
	h := ripemd160.New()
	h.Write(sum[:])
	out := make([]byte, 0, 23)
	out = append(out, 0xa9, 20)
	out = append(out, h.Sum(nil)...)
	out = append(out, 0x87)
	return out
}

func cppAppendMinimalPushes(dst, data []byte) []byte {
	for len(data) > 0 {
		n := min(len(data), 520)
		switch {
		case n <= 75:
			dst = append(dst, byte(n))
		case n <= 255:
			dst = append(dst, 0x4c, byte(n))
		default:
			dst = le.AppendUint16(append(dst, 0x4d), uint16(n))
		}
		dst = append(dst, data[:n]...)
		data = data[n:]
	}
	return dst
}

func cppComputeDraftSigHash(
	inputs []struct {
		point    [36]byte
		script   []byte
		sequence uint32
	},
	outputs []struct {
		koinu  int64
		script []byte
	},
	prev []Prevout,
	index int,
	code []byte,
	kind byte,
) [32]byte {
	mode := kind & 0x7f
	anyone := kind&0x80 != 0
	tag := sha256.Sum256([]byte("DogecoinPQSighash"))
	h := sha256.New()
	addHash := func(b []byte) { d := sha256.Sum256(b); h.Write(d[:]) }
	h.Write(tag[:])
	h.Write(tag[:])
	h.Write([]byte{0, kind})
	var verLock [4]byte
	binary.LittleEndian.PutUint32(verLock[:], 2)
	h.Write(verLock[:])
	binary.LittleEndian.PutUint32(verLock[:], 99)
	h.Write(verLock[:])
	if !anyone {
		pts, amts, spks, seqs := sha256.New(), sha256.New(), sha256.New(), sha256.New()
		var amtBuf [8]byte
		var seqBuf [4]byte
		for i, in := range inputs {
			pts.Write(in.point[:])
			binary.LittleEndian.PutUint64(amtBuf[:], uint64(prev[i].Koinu))
			amts.Write(amtBuf[:])
			spks.Write(encodedScript(prev[i].ScriptPubKey))
			binary.LittleEndian.PutUint32(seqBuf[:], in.sequence)
			seqs.Write(seqBuf[:])
		}
		h.Write(pts.Sum(nil))
		h.Write(amts.Sum(nil))
		h.Write(spks.Sum(nil))
		h.Write(seqs.Sum(nil))
	}
	serializeOut := func(o struct {
		koinu  int64
		script []byte
	}) []byte {
		var b bytes.Buffer
		_ = binary.Write(&b, binary.LittleEndian, o.koinu)
		b.Write(encodedScript(o.script))
		return b.Bytes()
	}
	if mode == 1 {
		var allOuts bytes.Buffer
		for _, o := range outputs {
			allOuts.Write(serializeOut(o))
		}
		addHash(allOuts.Bytes())
	}
	h.Write([]byte{0})
	if anyone {
		in := inputs[index]
		h.Write(in.point[:])
		var amtBuf [8]byte
		binary.LittleEndian.PutUint64(amtBuf[:], uint64(prev[index].Koinu))
		h.Write(amtBuf[:])
		h.Write(encodedScript(prev[index].ScriptPubKey))
		var seqBuf [4]byte
		binary.LittleEndian.PutUint32(seqBuf[:], in.sequence)
		h.Write(seqBuf[:])
	} else {
		var idxBuf [4]byte
		binary.LittleEndian.PutUint32(idxBuf[:], uint32(index))
		h.Write(idxBuf[:])
	}
	if mode == 3 {
		addHash(serializeOut(outputs[index]))
	}
	addHash(encodedScript(code))
	return [32]byte(h.Sum(nil))
}

func cppSerializeTx(inputs []struct {
	point    [36]byte
	script   []byte
	sequence uint32
}, outputs []struct {
	koinu  int64
	script []byte
}) []byte {
	var buf bytes.Buffer
	_ = binary.Write(&buf, binary.LittleEndian, uint32(2))
	buf.WriteByte(byte(len(inputs)))
	for _, in := range inputs {
		buf.Write(in.point[:])
		buf.Write(encodedScript(in.script))
		_ = binary.Write(&buf, binary.LittleEndian, in.sequence)
	}
	buf.WriteByte(byte(len(outputs)))
	for _, out := range outputs {
		_ = binary.Write(&buf, binary.LittleEndian, out.koinu)
		buf.Write(encodedScript(out.script))
	}
	_ = binary.Write(&buf, binary.LittleEndian, uint32(99))
	return buf.Bytes()
}

func TestCppOpenSSLCheckSigPQParity(t *testing.T) {
	bin := compileCppCheckSigPQVerifier(t)

	// 1. Pinned upstream signature fixtures (ml44, ml87, slh128s) + negative tampers
	t.Run("pinned_upstream_fixtures_and_bare_spends", func(t *testing.T) {
		tails := map[string]string{
			"ml44":    "6d6d6d6d7551",
			"ml87":    "6d6d6d6d6d6d6d7551",
			"slh128s": "6d6d6d6d6d6d6d6d6d51",
		}
		for name, tail := range tails {
			t.Run(name, func(t *testing.T) {
				data, err := os.ReadFile(filepath.Join("testdata", name+".json"))
				if err != nil {
					t.Fatal(err)
				}
				var v map[string]string
				if err := json.Unmarshal(data, &v); err != nil {
					t.Fatal(err)
				}
				if rc := runCppVerifySig(bin, v["commitment"], v["digest"], v["public_key"], v["signature"]); rc != 0 {
					t.Fatalf("C++ --verify-sig(%s) exit = %d, want 0", name, rc)
				}
				// Flip 1 bit of signature -> MUST exit 1
				sigBytes := fromHex(t, v["signature"])
				sigBytes[0] ^= 0x01
				if rc := runCppVerifySig(bin, v["commitment"], v["digest"], v["public_key"], hex.EncodeToString(sigBytes)); rc != 1 {
					t.Fatalf("C++ --verify-sig tampered sig(%s) exit = %d, want 1", name, rc)
				}
				// Flip 1 bit of commitment -> MUST exit 1
				comBytes := fromHex(t, v["commitment"])
				comBytes[1] ^= 0x01
				if rc := runCppVerifySig(bin, hex.EncodeToString(comBytes), v["digest"], v["public_key"], v["signature"]); rc != 1 {
					t.Fatalf("C++ --verify-sig tampered commitment(%s) exit = %d, want 1", name, rc)
				}

				// Full legacy bare transaction input check (Go + C++ parity)
				raw, prev := bareSpend(t, name, tail)
				if err := VerifyInput(raw, 0, prev); err != nil {
					t.Fatalf("Go VerifyInput(%s): %v", name, err)
				}
				if rc := runCppVerifyInput(bin, 0, raw, prev); rc != 0 {
					t.Fatalf("C++ --verify-input(%s) exit = %d, want 0", name, rc)
				}
				// Tamper prevout[1] amount -> both Go and C++ reject
				prev[1].Koinu++
				if err := VerifyInput(raw, 0, prev); err == nil {
					t.Fatalf("Go accepted tampered prevout amount for %s", name)
				}
				if rc := runCppVerifyInput(bin, 0, raw, prev); rc != 1 {
					t.Fatalf("C++ tampered prevout amount(%s) exit = %d, want 1", name, rc)
				}
			})
		}
	})

	// 2. P2SH + Bare across all 3 upstream algorithms and all 6 SIGHASH modes
	t.Run("p2sh_and_bare_all_six_sighash_modes", func(t *testing.T) {
		type signer struct {
			id   draftID
			pk   []byte
			com  []byte
			sign func([32]byte) ([]byte, error)
		}
		makeSigner := func(id draftID) signer {
			switch id {
			case ml44:
				pk, sk, err := mldsa44.GenerateKey(rand.Reader)
				if err != nil {
					t.Fatal(err)
				}
				pkb, _ := pk.MarshalBinary()
				h := sha256.Sum256(pkb)
				return signer{id: id, pk: pkb, com: append([]byte{byte(id)}, h[:]...), sign: func(d [32]byte) ([]byte, error) {
					sig := make([]byte, mldsa44.SignatureSize)
					return sig, mldsa44.SignTo(sk, d[:], []byte(context), false, sig)
				}}
			case ml87:
				pk, sk, err := mldsa87.GenerateKey(rand.Reader)
				if err != nil {
					t.Fatal(err)
				}
				pkb, _ := pk.MarshalBinary()
				h := sha256.Sum256(pkb)
				return signer{id: id, pk: pkb, com: append([]byte{byte(id)}, h[:]...), sign: func(d [32]byte) ([]byte, error) {
					sig := make([]byte, mldsa87.SignatureSize)
					return sig, mldsa87.SignTo(sk, d[:], []byte(context), false, sig)
				}}
			default:
				pk, sk, err := slhdsa.GenerateKey(rand.Reader, slhdsa.SHA2_128s)
				if err != nil {
					t.Fatal(err)
				}
				pkb, _ := pk.MarshalBinary()
				h := sha256.Sum256(pkb)
				return signer{id: id, pk: pkb, com: append([]byte{byte(id)}, h[:]...), sign: func(d [32]byte) ([]byte, error) {
					return slhdsa.SignDeterministic(&sk, slhdsa.NewMessage(d[:]), []byte(context))
				}}
			}
		}

		s44 := makeSigner(ml44)
		s87 := makeSigner(ml87)
		sSLH := makeSigner(slh128s)

		cases := []struct {
			name string
			s    signer
			p2sh bool
			kind byte
		}{
			{"ml44_bare_all", s44, false, 0x01},
			{"ml44_p2sh_none", s44, true, 0x02},
			{"ml87_p2sh_single", s87, true, 0x03},
			{"ml87_bare_all_acp", s87, false, 0x81},
			{"slh128s_p2sh_none_acp", sSLH, true, 0x82},
			{"slh128s_bare_single_acp", sSLH, false, 0x83},
		}

		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				code := cppBuildBareScript(t, tc.s.id, tc.s.com)
				spk := code
				if tc.p2sh {
					spk = cppBuildP2SH(code)
				}
				prev := []Prevout{
					{Koinu: 150_000_000, ScriptPubKey: []byte{0x51}},
					{Koinu: 250_000_000, ScriptPubKey: spk},
				}
				inputs := []struct {
					point    [36]byte
					script   []byte
					sequence uint32
				}{
					{point: [36]byte{0x01}, script: []byte{0x51}, sequence: 0xffffffff},
					{point: [36]byte{0x02}, script: nil, sequence: 0xfffffffe},
				}
				outputs := []struct {
					koinu  int64
					script []byte
				}{
					{koinu: 100_000_000, script: []byte{0x51}},
					{koinu: 299_000_000, script: []byte{0x52}},
				}
				digest := cppComputeDraftSigHash(inputs, outputs, prev, 1, code, tc.kind)
				sig, err := tc.s.sign(digest)
				if err != nil {
					t.Fatalf("sign: %v", err)
				}
				var unlock []byte
				unlock = cppAppendMinimalPushes(unlock, append(sig, tc.kind))
				unlock = cppAppendMinimalPushes(unlock, tc.s.pk)
				if tc.p2sh {
					unlock = append(unlock, byte(len(code)))
					unlock = append(unlock, code...)
				}
				inputs[1].script = unlock
				raw := cppSerializeTx(inputs, outputs)

				if err := VerifyInput(raw, 1, prev); err != nil {
					t.Fatalf("Go VerifyInput failed: %v", err)
				}
				if rc := runCppVerifyInput(bin, 1, raw, prev); rc != 0 {
					t.Fatalf("C++ --verify-input exit = %d, want 0", rc)
				}

				// Negative: flip P2SH hash or opcode byte -> both Go and C++ MUST reject
				badPrev := []Prevout{prev[0], {Koinu: prev[1].Koinu, ScriptPubKey: bytes.Clone(prev[1].ScriptPubKey)}}
				if tc.p2sh {
					badPrev[1].ScriptPubKey[5] ^= 0x01
				} else {
					badPrev[1].ScriptPubKey[34] = 0x61
				}
				if err := VerifyInput(raw, 1, badPrev); err == nil {
					t.Fatal("Go accepted mutated scriptPubKey")
				}
				if rc := runCppVerifyInput(bin, 1, raw, badPrev); rc != 1 {
					t.Fatalf("C++ mutated scriptPubKey exit = %d, want 1", rc)
				}
			})
		}
	})

	// 3. Optional full 39-case upstream spends.json corpus parity in C++
	if path := os.Getenv("DOGEPQ_SPENDS_JSON"); path != "" {
		t.Run("pinned_spends_corpus_cpp_parity", func(t *testing.T) {
			raw, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			if fmt.Sprintf("%x", sha256.Sum256(raw)) != "1765ba0e9d13339141f8f0ae3ab4b146da542407c3aa0db0ee7fc4e0e3a885b0" {
				t.Fatal("unexpected upstream corpus revision")
			}
			var rows [][]json.RawMessage
			if err := json.Unmarshal(raw, &rows); err != nil {
				t.Fatal(err)
			}
			var accepted, rejected int
			for _, row := range rows {
				if len(row) != 5 {
					continue
				}
				var label, wire, want string
				_ = json.Unmarshal(row[0], &label)
				if !strings.HasPrefix(label, "ML-DSA-") && !strings.HasPrefix(label, "SLH-DSA-") {
					continue
				}
				var coins [][2]json.RawMessage
				_ = json.Unmarshal(row[2], &coins)
				prev := make([]Prevout, len(coins))
				for i, c := range coins {
					_ = json.Unmarshal(c[0], &prev[i].Koinu)
					var spk string
					_ = json.Unmarshal(c[1], &spk)
					prev[i].ScriptPubKey = fromHex(t, spk)
				}
				_ = json.Unmarshal(row[3], &wire)
				_ = json.Unmarshal(row[4], &want)

				rc := runCppVerifyInput(bin, 0, fromHex(t, wire), prev)
				if (rc == 0) != (want == "OK") {
					t.Errorf("C++ %s: exit=%d, want %s", label, rc, want)
				}
				if rc == 0 {
					accepted++
				} else {
					rejected++
				}
			}
			if accepted != 17 || rejected != 22 {
				t.Fatalf("unexpected C++ corpus coverage: accepted=%d rejected=%d", accepted, rejected)
			}
		})
	}
}
