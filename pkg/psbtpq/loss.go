package psbtpq

import (
	"crypto/subtle"
	"encoding/hex"
	"os"
)

func lossMarker(pin DevicePin) ([]byte, error) {
	fp, err := PairFingerprint(pin)
	if err != nil {
		return nil, err
	}
	digest, err := hex.DecodeString(fp)
	if err != nil {
		return nil, ErrPairing
	}
	return append([]byte("dogecoin-pq:lost:regtest:v1\x00"), digest...), nil
}

func reportedLost(root *os.Root, pin DevicePin) bool {
	expected, err := lossMarker(pin)
	if err != nil {
		return false
	}
	raw, err := registryBytes(root, tombstone(pin), int64(len(expected)))
	return err == nil && subtle.ConstantTimeCompare(raw, expected) == 1
}

// ReportLost immediately denies the enrolled identity without requiring
// its device or key. Plain revocations and rotations cannot be converted.
func (s PairStore) ReportLost(expected string) error {
	root, err := s.open()
	if err != nil {
		return err
	}
	defer root.Close()
	pin, err := readPair(root, expected)
	if err != nil {
		return err
	}
	if reportedLost(root, pin) {
		return syncRegistry(root)
	}
	if err := checkActive(root, pin); err != nil {
		return err
	}
	data, err := lossMarker(pin)
	if err != nil {
		return err
	}
	return publishRegistry(root, tombstone(pin), data)
}
