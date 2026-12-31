package address

// EncodeP2MRRegtest encodes a 32-byte, opaque root in the upstream
// Regtest witness-v2 envelope. This does not establish a spend policy.
func EncodeP2MRRegtest(root [32]byte) (string, error) {
	words, err := convertBits(root[:], 8, 5, true)
	if err != nil {
		return "", err
	}
	return bech32mEncode("dcrt", append([]byte{2}, words...))
}

// DecodeP2MRRegtest never selects a profile from a shared script prefix.
func DecodeP2MRRegtest(addr string) ([32]byte, error) {
	hrp, words, err := bech32mDecode(addr)
	if err != nil {
		return [32]byte{}, err
	}
	if hrp != "dcrt" || len(words) != 53 || words[0] != 2 {
		return [32]byte{}, ErrInvalidAddress
	}
	b, err := convertBits(words[1:], 5, 8, false)
	if err != nil || len(b) != 32 {
		return [32]byte{}, ErrInvalidAddress
	}
	return [32]byte(b), nil
}
