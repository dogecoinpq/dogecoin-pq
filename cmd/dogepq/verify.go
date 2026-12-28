package main

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"

	"github.com/dogecoinpq/dogecoin-pq/pkg/checksigpq"
)

const maxProofJSON = 32 * 1024

// verifyDraft reads one bounded object with exactly four unique hex fields.
// No address, caller-specified context, or private key is part of this format.
func verifyDraft(in io.Reader, out io.Writer) error {
	data, err := io.ReadAll(io.LimitReader(in, maxProofJSON+1))
	if err != nil {
		return err
	}
	if len(data) > maxProofJSON {
		return errors.New("draft proof exceeds 32 KiB")
	}
	d := json.NewDecoder(bytes.NewReader(data))
	if tok, err := d.Token(); err != nil || tok != json.Delim('{') {
		return errors.New("expected a JSON proof object")
	}
	fields := make(map[string][]byte)
	for d.More() {
		tok, err := d.Token()
		if err != nil {
			return err
		}
		name, _ := tok.(string)
		switch name {
		case "commitment", "digest", "public_key", "signature":
		default:
			return errors.New("unexpected field in draft proof")
		}
		if _, seen := fields[name]; seen {
			return fmt.Errorf("duplicate %s", name)
		}
		var value string
		if err := d.Decode(&value); err != nil || value == "" {
			return fmt.Errorf("expected nonempty hex string for %s", name)
		}
		fields[name], err = hex.DecodeString(value)
		if err != nil {
			return fmt.Errorf("invalid hex for %s", name)
		}
	}
	if tok, err := d.Token(); err != nil || tok != json.Delim('}') || len(fields) != 4 {
		return errors.New("expected commitment, digest, public_key and signature")
	}
	if _, err := d.Token(); err != io.EOF {
		return errors.New("trailing data after draft proof")
	}
	if len(fields["digest"]) != 32 {
		return errors.New("expected a 32-byte digest")
	}
	if err := checksigpq.Verify(fields["commitment"], [32]byte(fields["digest"]), fields["public_key"], fields["signature"]); err != nil {
		return err
	}
	return json.NewEncoder(out).Encode(map[string]any{
		"draft_revision":                      checksigpq.Revision,
		"signature_valid_for_supplied_digest": true,
		"transaction_checked":                 false,
		"chain_state_checked":                 false,
	})
}
