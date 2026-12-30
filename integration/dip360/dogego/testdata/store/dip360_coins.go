//go:build dip360regtest

package store

// Share the native coin codec with the isolated Regtest batch. Opening
// a second chainstate DB would split the crash boundary from the undo log.
func DIP360CoinValue(e UtxoEntry) []byte {
	return encodeUtxoCoinValue(nil, e.Value, int32(e.Height), e.Coinbase, e.PkScript)
}

func DIP360DecodeCoin(v []byte) (UtxoEntry, bool) {
	if len(v) < 13 || v[12] > 1 || len(v) > 10013 {
		return UtxoEntry{}, false
	}
	return decodeUtxoCoinValue(v)
}

func (u *UtxoCache) DIP360Coins(visit func(key, value []byte) bool) error {
	return u.forEachCoinSorted(func(k [36]byte, e UtxoEntry) bool {
		return visit(utxoCoinKey(k), DIP360CoinValue(e))
	})
}

func (u *UtxoCache) DIP360RestoredHeight(height int64) {
	u.lock()
	defer u.unlock()
	u.tipHeight = height
}
