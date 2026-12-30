// Package audit implements a strictly read-only Dogecoin UTXO public-key
// exposure auditor (Issue #3). It never accepts, reads, stores, or touches
// private keys or wallet RPC methods.
package audit

import (
	"bytes"
	"crypto/sha256"

	"golang.org/x/crypto/ripemd160" //nolint:staticcheck // Required by Dogecoin HASH160 (RIPEMD160(SHA256(x))).
)

// ScriptClass classifies a spendable Dogecoin UTXO by its public-key exposure profile.
type ScriptClass string

const (
	ClassP2PK           ScriptClass = "p2pk"
	ClassP2PKHExposed   ScriptClass = "p2pkh_exposed"
	ClassP2PKHUnexposed ScriptClass = "p2pkh_unexposed"
	ClassP2SH           ScriptClass = "p2sh"
	ClassBareMultisig   ScriptClass = "bare_multisig_exposed"
	ClassP2PQH          ScriptClass = "p2pqh_local"
	ClassDualRegtest    ScriptClass = "dual_regtest_local"
	ClassCheckSigPQBare ScriptClass = "checksigpq_draft_bare"
	ClassDIP360Draft    ScriptClass = "dip360_draft_witness"
	ClassOpReturn       ScriptClass = "op_return_unspendable"
	ClassOther          ScriptClass = "other"
)

// IsImmediatelyExposed reports whether the UTXO's raw secp256k1 public key is
// already visible on-chain (vulnerable to offline Shor attacks while dormant).
func (c ScriptClass) IsImmediatelyExposed() bool {
	return c == ClassP2PK || c == ClassP2PKHExposed || c == ClassBareMultisig
}

// IsPQTemplate reports whether the output matches a recognized post-quantum
// script template (either local research format or pinned upstream draft).
// A pattern match does not imply mainnet consensus enforcement.
func (c ScriptClass) IsPQTemplate() bool {
	return c == ClassP2PQH || c == ClassDualRegtest || c == ClassCheckSigPQBare || c == ClassDIP360Draft
}

// Hash160 computes Dogecoin's standard HASH160 = RIPEMD160(SHA256(data)).
func Hash160(data []byte) [20]byte {
	s := sha256.Sum256(data)
	r := ripemd160.New()
	_, _ = r.Write(s[:])
	var out [20]byte
	copy(out[:], r.Sum(nil))
	return out
}

// ClassifyScriptPubKey classifies a raw scriptPubKey.
// For P2PKH outputs, it returns ClassP2PKHUnexposed along with the 20-byte
// pubkey hash; the caller upgrades it to ClassP2PKHExposed if that hash has
// ever revealed its public key in a prior spend.
func ClassifyScriptPubKey(script []byte) (class ScriptClass, p2pkhHash [20]byte, hasP2PKH bool) {
	if len(script) == 0 {
		return ClassOther, p2pkhHash, false
	}
	// OP_RETURN (provably unspendable)
	if script[0] == 0x6a {
		return ClassOpReturn, p2pkhHash, false
	}
	// P2PKH: OP_DUP OP_HASH160 OP_PUSHBYTES_20 <20B> OP_EQUALVERIFY OP_CHECKSIG
	if len(script) == 25 &&
		script[0] == 0x76 && script[1] == 0xa9 && script[2] == 0x14 &&
		script[23] == 0x88 && script[24] == 0xac {
		copy(p2pkhHash[:], script[3:23])
		return ClassP2PKHUnexposed, p2pkhHash, true
	}
	// P2SH: OP_HASH160 OP_PUSHBYTES_20 <20B> OP_EQUAL
	if len(script) == 23 &&
		script[0] == 0xa9 && script[1] == 0x14 && script[22] == 0x87 {
		return ClassP2SH, p2pkhHash, false
	}
	// P2PK (compressed 33B or uncompressed 65B): <pubkey> OP_CHECKSIG
	if isP2PK(script) {
		return ClassP2PK, p2pkhHash, false
	}
	// Bare multisig: OP_M <pk1> ... <pkN> OP_N OP_CHECKMULTISIG
	if isBareMultisig(script) {
		return ClassBareMultisig, p2pkhHash, false
	}
	// Local DIP-PQ-0003 native P2PQH: OP_0 PUSH34 <ver=0x00 || local algID || 32B non-zero pk_hash>
	if isLocalP2PQH(script) {
		return ClassP2PQH, p2pkhHash, false
	}
	// Local Regtest 68-byte dual-signature template (pqdual.h)
	if isLocalDualRegtest(script) {
		return ClassDualRegtest, p2pkhHash, false
	}
	// Pinned upstream dogecoin/dips#12 canonical bare OP_CHECKSIGPQ (0xb8) template
	if isUpstreamCheckSigPQBare(script) {
		return ClassCheckSigPQBare, p2pkhHash, false
	}
	// External DIP-360 draft native witness program: OP_2/OP_3 PUSH32 <32B non-zero program>
	if isDIP360DraftWitness(script) {
		return ClassDIP360Draft, p2pkhHash, false
	}
	return ClassOther, p2pkhHash, false
}

func isZeroSlice(b []byte) bool {
	for _, v := range b {
		if v != 0 {
			return false
		}
	}
	return true
}

func isLocalP2PQH(script []byte) bool {
	if len(script) != 36 || script[0] != 0x00 || script[1] != 0x22 || script[2] != 0x00 {
		return false
	}
	switch script[3] {
	case 0x01, 0x02, 0x03, 0x11:
		return !isZeroSlice(script[4:36])
	default:
		return false
	}
}

func isLocalDualRegtest(script []byte) bool {
	if len(script) != 68 {
		return false
	}
	return bytes.HasPrefix(script, []byte{37, 'D', 'P', 'Q', 'H', 0x01}) &&
		bytes.Equal(script[38:46], []byte{0x75, 0x6d, 0x6d, 0x6d, 0x6d, 0x76, 0xa9, 0x14}) &&
		bytes.Equal(script[66:], []byte{0x88, 0xac}) &&
		!isZeroSlice(script[6:38]) &&
		!isZeroSlice(script[46:66])
}

func isUpstreamCheckSigPQBare(script []byte) bool {
	if len(script) < 41 || script[0] != 33 || script[34] != 0xb8 || isZeroSlice(script[2:34]) {
		return false
	}
	// Upstream draft IDs (strictly isolated from local DIP-PQ-0001 IDs):
	//   0x02 SLH-DSA-SHA2-128s -> 45B (9 OP_2DROP + OP_1)
	//   0x03 ML-DSA-44         -> 41B (4 OP_2DROP + OP_DROP + OP_1)
	//   0x05 ML-DSA-87         -> 44B (7 OP_2DROP + OP_DROP + OP_1)
	switch script[1] {
	case 0x02:
		return bytes.Equal(script[35:], []byte{0x6d, 0x6d, 0x6d, 0x6d, 0x6d, 0x6d, 0x6d, 0x6d, 0x6d, 0x51})
	case 0x03:
		return bytes.Equal(script[35:], []byte{0x6d, 0x6d, 0x6d, 0x6d, 0x75, 0x51})
	case 0x05:
		return bytes.Equal(script[35:], []byte{0x6d, 0x6d, 0x6d, 0x6d, 0x6d, 0x6d, 0x6d, 0x75, 0x51})
	default:
		return false
	}
}

func isDIP360DraftWitness(script []byte) bool {
	return len(script) == 34 &&
		(script[0] == 0x52 || script[0] == 0x53) &&
		script[1] == 0x20 &&
		!isZeroSlice(script[2:34])
}

func isP2PK(script []byte) bool {
	if len(script) == 35 && script[0] == 0x21 && (script[1] == 0x02 || script[1] == 0x03) && script[34] == 0xac {
		return true
	}
	if len(script) == 67 && script[0] == 0x41 && script[1] == 0x04 && script[66] == 0xac {
		return true
	}
	return false
}

func isValidPubKeyBytes(b []byte) bool {
	if len(b) == 33 && (b[0] == 0x02 || b[0] == 0x03) {
		return true
	}
	if len(b) == 65 && b[0] == 0x04 {
		return true
	}
	return false
}

func isBareMultisig(script []byte) bool {
	// Minimum: OP_1 <33B pk> OP_1 OP_CHECKMULTISIG = 37 bytes
	if len(script) < 37 || script[len(script)-1] != 0xae {
		return false
	}
	m, ok := smallIntOpcode(script[0])
	if !ok || m < 1 || m > 16 {
		return false
	}
	n, ok := smallIntOpcode(script[len(script)-2])
	if !ok || n < m || n > 16 {
		return false
	}
	pos := 1
	end := len(script) - 2
	count := 0
	for pos < end {
		pushLen := int(script[pos])
		if pushLen != 33 && pushLen != 65 {
			return false
		}
		pos++
		if pos+pushLen > end {
			return false
		}
		if !isValidPubKeyBytes(script[pos : pos+pushLen]) {
			return false
		}
		pos += pushLen
		count++
	}
	return pos == end && count == n
}

func smallIntOpcode(op byte) (int, bool) {
	if op >= 0x51 && op <= 0x60 {
		return int(op-0x50), true
	}
	return 0, false
}

// ExtractRevealedP2PKHHash parses a standard P2PKH scriptSig (`<DER sig+sighash> <pubkey>`)
// and returns HASH160(pubkey) when a valid secp256k1 public key is revealed.
func ExtractRevealedP2PKHHash(scriptSig []byte) ([20]byte, bool) {
	var zero [20]byte
	pushes, ok := parseDataPushes(scriptSig, 2)
	if !ok || len(pushes) != 2 {
		return zero, false
	}
	sig, pub := pushes[0], pushes[1]
	// Standard DER ECDSA signature + 1-byte sighash flag: starts with 0x30, length 8..74 bytes.
	if len(sig) < 8 || len(sig) > 74 || sig[0] != 0x30 {
		return zero, false
	}
	if !isValidPubKeyBytes(pub) {
		return zero, false
	}
	return Hash160(pub), true
}

func parseDataPushes(script []byte, maxPushes int) ([][]byte, bool) {
	var out [][]byte
	pos := 0
	for pos < len(script) {
		if len(out) >= maxPushes {
			return nil, false
		}
		op := script[pos]
		pos++
		var size int
		switch {
		case op >= 1 && op <= 75:
			size = int(op)
		case op == 0x4c: // OP_PUSHDATA1
			if pos+1 > len(script) {
				return nil, false
			}
			size = int(script[pos])
			pos++
		case op == 0x4d: // OP_PUSHDATA2
			if pos+2 > len(script) {
				return nil, false
			}
			size = int(script[pos]) | int(script[pos+1])<<8
			pos += 2
		default:
			return nil, false
		}
		if pos+size > len(script) {
			return nil, false
		}
		out = append(out, script[pos:pos+size])
		pos += size
	}
	return out, true
}
