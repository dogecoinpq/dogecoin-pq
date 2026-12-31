package strictjson

import (
	"bytes"
	"encoding/json"
	"testing"
)

func TestUniqueFieldsEdgeCases(t *testing.T) {
	accept := []struct {
		raw   string
		depth int
	}{
		{`1`, 0},
		{`"ok"`, 0},
		{`true`, 0},
		{`{}`, 0},
		{`[]`, 0},
		{`{"a":1,"b":"x"}`, 1},
		{`{"a":{"b":[1,2,3]}}`, 3},
	}
	for _, tc := range accept {
		if !UniqueFields(json.NewDecoder(bytes.NewReader([]byte(tc.raw))), tc.depth) {
			t.Fatalf("UniqueFields(%s, %d) = false, want true", tc.raw, tc.depth)
		}
	}

	reject := []struct {
		name  string
		raw   string
		depth int
	}{
		{"negative_depth", `1`, -1},
		{"top_null", `null`, 2},
		{"field_null", `{"a":null}`, 2},
		{"array_null", `[1,null]`, 2},
		{"duplicate_key", `{"a":1,"a":2}`, 2},
		{"case_aliased_key", `{"Port":1,"port":2}`, 2},
		{"non_ascii_key", `{"caf\u00e9":1}`, 2},
		{"depth_exceeded_obj", `{"a":{"b":1}}`, 1},
		{"depth_exceeded_arr", `[[1]]`, 1},
		{"truncated_obj", `{"a":1`, 2},
		{"truncated_arr", `[1,2`, 2},
		{"empty", ``, 2},
	}
	for _, tc := range reject {
		if UniqueFields(json.NewDecoder(bytes.NewReader([]byte(tc.raw))), tc.depth) {
			t.Fatalf("%s: UniqueFields(%s, %d) = true, want false", tc.name, tc.raw, tc.depth)
		}
	}
}

func FuzzUniqueFields(f *testing.F) {
	for _, seed := range []string{
		`{}`,
		`{"Legacy":{"Port":1,"User":"u","Password":"p"},"Source":"mr"}`,
		`{"a":1,"A":2}`,
		`{"a":null}`,
		`{"\u0080":1}`,
		`[[[[1]]]]`,
		`{"a":[1,true,"s",{"b":2}]}`,
		``,
		`{`,
		`null`,
	} {
		f.Add([]byte(seed), 3)
	}

	f.Fuzz(func(t *testing.T, raw []byte, depth int) {
		if len(raw) > 16*1024 {
			return
		}
		if depth > 16 {
			depth = 16
		}
		if depth < -1 {
			depth = -1
		}
		ok := UniqueFields(json.NewDecoder(bytes.NewReader(raw)), depth)
		if depth < 0 && ok {
			t.Fatalf("UniqueFields accepted negative depth %d", depth)
		}
		if !ok {
			return
		}
		// Deterministic re-check.
		if !UniqueFields(json.NewDecoder(bytes.NewReader(raw)), depth) {
			t.Fatalf("UniqueFields non-deterministic")
		}
		// Any accepted value must be valid JSON decodable by encoding/json.
		var v any
		if err := json.NewDecoder(bytes.NewReader(raw)).Decode(&v); err != nil {
			t.Fatalf("UniqueFields accepted undecodable JSON: %v", err)
		}
		if v == nil {
			t.Fatalf("UniqueFields accepted top-level null")
		}
	})
}
