package address

// EncodeDIP360Regtest encodes only the experimental rdpq witness envelope.
// The input is an external witness program, never a local P2PQH key hash.
func EncodeDIP360Regtest(version byte, program [32]byte) (string, error) {
	if (version != 2 && version != 3) || program == [32]byte{} {
		return "", ErrInvalidAddress
	}
	words, err := convertBits(program[:], 8, 5, true)
	if err != nil {
		return "", err
	}
	return bech32mEncode("rdpq", append([]byte{version}, words...))
}

// DecodeDIP360Regtest requires the caller to choose the active witness version.
func DecodeDIP360Regtest(addr string, version byte) ([32]byte, error) {
	hrp, words, err := bech32mDecode(addr)
	if err != nil {
		return [32]byte{}, err
	}
	if hrp != "rdpq" || len(words) != 53 || (version != 2 && version != 3) || words[0] != version {
		return [32]byte{}, ErrInvalidAddress
	}
	raw, err := convertBits(words[1:], 5, 8, false)
	if err != nil || len(raw) != 32 || [32]byte(raw) == [32]byte{} {
		return [32]byte{}, ErrInvalidAddress
	}
	return [32]byte(raw), nil
}
