package strictjson

import (
	"encoding/json"
	"strings"
	"testing"
)

func checkUnique(raw string, depth int) bool {
	return UniqueFields(json.NewDecoder(strings.NewReader(raw)), depth)
}

func TestUniqueFieldsValidInputs(t *testing.T) {
	cases := []struct {
		name  string
		raw   string
		depth int
	}{
		{"scalar_string", `"hello"`, 0},
		{"scalar_number", `42`, 0},
		{"scalar_bool", `true`, 0},
		{"empty_object", `{}`, 0},
		{"empty_array", `[]`, 0},
		{"flat_object", `{"a":1,"b":"two","c":false}`, 1},
		{"exact_depth_nested", `{"a":{"b":[1,2,{"c":3}]}}`, 4},
		{"same_key_in_distinct_objects", `[{"id":1,"name":"x"},{"id":2,"name":"y"}]`, 3},
		{"same_key_parent_and_child", `{"a":{"a":1}}`, 2},
		{"ascii_boundary_char_0x7f", "{\"a\x7f\":1}", 1},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if !checkUnique(tc.raw, tc.depth) {
				t.Fatalf("UniqueFields(%s, %d) = false, want true", tc.raw, tc.depth)
			}
		})
	}
}

func TestUniqueFieldsRejections(t *testing.T) {
	cases := []struct {
		name  string
		raw   string
		depth int
	}{
		{"negative_depth", `1`, -1},
		{"empty_stream", ``, 4},
		{"top_level_null", `null`, 4},
		{"nested_null_value", `{"a":null}`, 4},
		{"array_null_value", `[1,null,2]`, 4},
		{"duplicate_exact_key", `{"a":1,"a":2}`, 4},
		{"duplicate_case_aliased_key", `{"Amount":1,"amount":2}`, 4},
		{"duplicate_unicode_escaped_alias", `{"a":1,"\u0041":2}`, 4},
		{"duplicate_nested_object_key", `{"outer":{"k":1,"K":2}}`, 4},
		{"duplicate_key_inside_array", `[{"ok":1},{"dup":1,"DUP":2}]`, 4},
		{"non_ascii_key_utf8", `{"café":1}`, 4},
		{"non_ascii_key_escape", `{"\u0080":1}`, 4},
		{"depth_exceeded_object", `{"a":{"b":1}}`, 1},
		{"depth_exceeded_array", `[[1]]`, 1},
		{"malformed_object_unclosed", `{"a":1`, 4},
		{"malformed_array_unclosed", `[1,2`, 4},
		{"malformed_non_string_key", `{1:2}`, 4},
		{"malformed_missing_value", `{"a":}`, 4},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if checkUnique(tc.raw, tc.depth) {
				t.Fatalf("UniqueFields(%s, %d) = true, want false", tc.raw, tc.depth)
			}
		})
	}
}
