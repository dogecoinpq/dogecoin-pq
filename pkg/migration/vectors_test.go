package migration

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

type migrationVectorFile struct {
	Schema           string `json:"schema"`
	CommitDomain     string `json:"commit_domain"`
	OpReturnPrefix   string `json:"op_return_prefix"`
	MinConfirmations int64  `json:"min_confirmations"`
	Valid            []struct {
		Name               string `json:"name"`
		Intent             Intent `json:"intent"`
		CommitHashHex      string `json:"commit_hash_hex"`
		OpReturnPayloadHex string `json:"op_return_payload_hex"`
	} `json:"valid"`
	Invalid []struct {
		Name   string `json:"name"`
		Intent Intent `json:"intent"`
		Reason string `json:"reason"`
	} `json:"invalid"`
}

func TestMigrationCrossLanguageVectors(t *testing.T) {
	path := filepath.Join("..", "..", "vectors", "migration_v1.json")
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read vectors %s: %v", path, err)
	}
	var vf migrationVectorFile
	if err := json.Unmarshal(raw, &vf); err != nil {
		t.Fatalf("unmarshal vectors: %v", err)
	}
	if vf.CommitDomain != CommitDomain {
		t.Fatalf("commit_domain = %q, want %q", vf.CommitDomain, CommitDomain)
	}
	if vf.MinConfirmations != MinCommitConfirmations {
		t.Fatalf("min_confirmations = %d, want %d", vf.MinConfirmations, MinCommitConfirmations)
	}
	if len(vf.Valid) == 0 || len(vf.Invalid) == 0 {
		t.Fatal("expected non-empty valid and invalid migration vectors")
	}

	for _, tc := range vf.Valid {
		t.Run("valid/"+tc.Name, func(t *testing.T) {
			got, err := BuildCommitment(tc.Intent)
			if err != nil {
				t.Fatalf("BuildCommitment: %v", err)
			}
			if got.HashHex != tc.CommitHashHex {
				t.Fatalf("commit_hash_hex = %s, want %s", got.HashHex, tc.CommitHashHex)
			}
			if got.OpReturnHex != tc.OpReturnPayloadHex {
				t.Fatalf("op_return_payload_hex = %s, want %s", got.OpReturnHex, tc.OpReturnPayloadHex)
			}
		})
	}

	for _, tc := range vf.Invalid {
		t.Run("invalid/"+tc.Name, func(t *testing.T) {
			if got, err := BuildCommitment(tc.Intent); err == nil {
				t.Fatalf("expected error (%s), got %+v", tc.Reason, got)
			}
		})
	}
}
