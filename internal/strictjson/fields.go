// Package strictjson checks bounded wallet messages before typed decoding.
package strictjson

import (
	"encoding/json"
	"strings"
)

// UniqueFields consumes one value. Reject duplicate or case-aliased keys,
// non-ASCII field names, nulls and nesting beyond the supplied depth.
func UniqueFields(d *json.Decoder, remaining int) bool {
	if remaining < 0 {
		return false
	}
	tok, err := d.Token()
	if err != nil || tok == nil {
		return false
	}
	if tok != json.Delim('{') && tok != json.Delim('[') {
		return true
	}
	seen := map[string]bool{}
	for d.More() {
		if tok == json.Delim('{') {
			k, err := d.Token()
			key, ok := k.(string)
			if err != nil || !ok {
				return false
			}
			for _, c := range key {
				if c > 127 {
					return false
				}
			}
			key = strings.ToLower(key)
			if seen[key] {
				return false
			}
			seen[key] = true
		}
		if !UniqueFields(d, remaining-1) {
			return false
		}
	}
	_, err = d.Token()
	return err == nil
}
