package recovery

import (
	"bytes"
	"crypto/rand"
	"encoding/binary"
	"fmt"
	"slices"

	"github.com/dogecoinpq/dogecoin-pq/pkg/address"
	"github.com/dogecoinpq/dogecoin-pq/pkg/hd"
	"github.com/dogecoinpq/dogecoin-pq/pkg/pqc"
)

const (
	multiHeader = "DPQB\x02"
	recordSize  = bodySize + 3*4
	MaxAccounts = 64
)

// AccountSource borrows a v1 snapshot and its separate key for packing.
// State pins the expected plan. Next records the first unissued slot on each branch, including reservations.
// Do not log this value. Clear the borrowed recovery key after use.
type AccountSource struct {
	Snapshot []byte       `json:"-"`
	Key      []byte       `json:"-"`
	State    AccountState `json:"-"`
}

// Format prevents accidental disclosure of either artifact in diagnostics.
func (AccountSource) Format(s fmt.State, _ rune) { _, _ = s.Write([]byte("[redacted]")) }

// AccountState identifies the complete fixed plan and its issuance cursors.
// A cursor equal to the corresponding count denotes an exhausted branch.
type AccountState struct {
	Plan Plan
	Next [3]uint32
}

type accountID struct {
	profile   Profile
	algorithm pqc.AlgorithmID
	account   uint32
}

func (p Plan) id() accountID { return accountID{p.Profile, p.Algorithm, p.Account} }

// MultiWallet owns all restored accounts on one network. Copies share retirement.
type MultiWallet struct {
	states  []AccountState
	wallets map[accountID]*Wallet
}

func (m *MultiWallet) States() []AccountState {
	if m == nil {
		return nil
	}
	return slices.Clone(m.states)
}

// Lookup selects an exact identity. A short fingerprint or a positional index
// cannot distinguish accounts safely. Close the set after use.
// Closing a returned wallet retires that account for every alias of the set.
func (m *MultiWallet) Lookup(profile Profile, alg pqc.AlgorithmID, account uint32) (*Wallet, error) {
	if m != nil {
		w := m.wallets[accountID{profile, alg, account}]
		if w != nil {
			if !w.master.IsActive() {
				return nil, hd.ErrMasterRetired
			}
			alias := *w
			return &alias, nil
		}
	}
	return nil, ErrPlan
}

func (m *MultiWallet) Close() {
	if m != nil {
		for _, w := range m.wallets {
			w.Close()
		}
	}
}

func writeNext(record []byte, next [3]uint32) {
	for branch, cursor := range next {
		binary.BigEndian.PutUint32(record[bodySize+branch*4:], cursor)
	}
}

// Validate every record before making any signing material available.
func parseStates(body []byte, expected address.Network) ([]AccountState, error) {
	if len(body) < recordSize || len(body) > MaxAccounts*recordSize || len(body)%recordSize != 0 {
		return nil, ErrBackup
	}
	states := make([]AccountState, len(body)/recordSize)
	seen := make(map[accountID]bool, len(states))
	for i := range states {
		record := body[i*recordSize:][:recordSize]
		p, err := decodePlan(record[:bodySize], expected)
		if err != nil {
			return nil, ErrBackup
		}
		if seen[p.id()] {
			return nil, ErrPlan
		}
		seen[p.id()] = true
		states[i].Plan = p
		for b, limit := range p.Counts {
			cursor := binary.BigEndian.Uint32(record[bodySize+b*4:])
			if cursor > limit {
				return nil, ErrPlan
			}
			states[i].Next[b] = cursor
		}
	}
	return states, nil
}

func sealMulti(body []byte) ([]byte, []byte, error) {
	key := make([]byte, keySize)
	rand.Read(key)
	aead, err := envelope(key)
	if err != nil {
		clear(key)
		return nil, nil, err
	}
	return aead.Seal([]byte(multiHeader), nil, body, []byte(multiHeader)), key, nil
}

// PackMulti consolidates independently generated v1 snapshots without
// replacing their seeds. Store the new random key separately from the blob.
// ErrPlan indicates invalid caller metadata or a duplicate identity.
// ErrBackup indicates an invalid source artifact, key or network.
func PackMulti(sources []AccountSource, expected address.Network) (snapshot, key []byte, err error) {
	if len(sources) == 0 || len(sources) > MaxAccounts {
		return nil, nil, ErrPlan
	}
	body := make([]byte, len(sources)*recordSize)
	defer clear(body)
	for i, source := range sources {
		raw, err := openSnapshot(source.Snapshot, source.Key)
		if err != nil {
			return nil, nil, ErrBackup
		}
		record := body[i*recordSize:][:recordSize]
		copy(record, raw)
		clear(raw)
		writeNext(record, source.State.Next)
	}
	states, err := parseStates(body, expected)
	if err != nil {
		return nil, nil, err
	}
	for i, state := range states {
		if state.Plan != sources[i].State.Plan {
			return nil, nil, ErrPlan
		}
	}
	return sealMulti(body)
}

func openMulti(snapshot, key []byte, expected address.Network) ([]byte, []AccountState, error) {
	aead, err := envelope(key)
	if err != nil || !bytes.HasPrefix(snapshot, []byte(multiHeader)) {
		return nil, nil, ErrBackup
	}
	size := len(snapshot) - len(multiHeader) - aead.Overhead()
	if size < recordSize || size > MaxAccounts*recordSize || size%recordSize != 0 {
		return nil, nil, ErrBackup
	}
	body, err := aead.Open(nil, nil, snapshot[len(multiHeader):], []byte(multiHeader))
	if err != nil {
		return nil, nil, ErrBackup
	}
	states, err := parseStates(body, expected)
	if err != nil {
		clear(body)
		// Invalid state read from an archive is a backup error.
		return nil, nil, ErrBackup
	}
	return body, states, nil
}

// RestoreMulti authenticates the complete set and returns all accounts or none.
func RestoreMulti(snapshot, key []byte, expected address.Network) (*MultiWallet, error) {
	body, states, err := openMulti(snapshot, key, expected)
	if err != nil {
		return nil, err
	}
	defer clear(body)
	m := &MultiWallet{states, make(map[accountID]*Wallet, len(states))}
	for i, state := range states {
		w, err := openWallet(state.Plan, body[i*recordSize:][:32])
		if err != nil {
			m.Close()
			return nil, err
		}
		m.wallets[state.Plan.id()] = w
	}
	return m, nil
}

// AdvanceMulti reseals the entire set under a fresh recovery key. Pass an
// updated copy of States in its original order. This checks monotonicity
// relative to the supplied snapshot only. Keep a trusted freshness record.
func AdvanceMulti(snapshot, key []byte, expected address.Network, updated []AccountState) ([]byte, []byte, error) {
	body, states, err := openMulti(snapshot, key, expected)
	if err != nil {
		return nil, nil, err
	}
	defer clear(body)
	if len(updated) != len(states) {
		return nil, nil, ErrPlan
	}
	for i, state := range updated {
		if state.Plan != states[i].Plan {
			return nil, nil, ErrPlan
		}
		for b, next := range state.Next {
			if next < states[i].Next[b] || next > state.Plan.Counts[b] {
				return nil, nil, ErrPlan
			}
		}
		writeNext(body[i*recordSize:][:recordSize], state.Next)
	}
	return sealMulti(body)
}
