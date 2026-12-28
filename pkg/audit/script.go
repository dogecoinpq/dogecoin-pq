// Package audit implements a strictly read-only Dogecoin UTXO public-key
// exposure auditor (Issue #3). It never accepts, reads, stores, or touches
// private keys or wallet RPC methods.
package audit

import (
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
	ClassOpReturn       ScriptClass = "op_return_unspendable"
	ClassOther          ScriptClass = "other"
)

// IsImmediatelyExposed reports whether the UTXO's raw secp256k1 public key is
// already visible on-chain (vulnerable to offline Shor attacks while dormant).
func (c ScriptClass) IsImmediatelyExposed() bool {
	return c == ClassP2PK || c == ClassP2PKHExposed || c == ClassBareMultisig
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
	return ClassOther, p2pkhHash, false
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
