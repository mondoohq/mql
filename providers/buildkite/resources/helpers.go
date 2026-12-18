// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"encoding/json"
	"sort"
	"strings"

	"go.mondoo.com/mql/llx"
)

// splitAddresses turns a space- or comma-separated allowlist, the form the API
// stores IP allowlists in, into its entries. Nil or blank input is the empty
// list; a caller that must tell an absent allowlist from an empty one checks
// for nil first.
func splitAddresses(s *string) []any {
	res := []any{}
	if s == nil {
		return res
	}
	for _, f := range strings.FieldsFunc(*s, func(r rune) bool {
		return r == ' ' || r == ',' || r == '\n' || r == '\t'
	}) {
		res = append(res, f)
	}
	return res
}

// settingBool reads a boolean provider setting. An absent key, or a value of
// another type, is null: the source provider has no such setting.
func settingBool(settings map[string]any, key string) *llx.RawData {
	if v, ok := settings[key].(bool); ok {
		return llx.BoolData(v)
	}
	return llx.NilData
}

// settingString reads a string provider setting, null when absent.
func settingString(settings map[string]any, key string) *llx.RawData {
	if v, ok := settings[key].(string); ok {
		return llx.StringData(v)
	}
	return llx.NilData
}

// stepTypes returns the distinct, sorted types of a pipeline's steps.
func stepTypes(steps []pipelineStep) []any {
	seen := map[string]struct{}{}
	for _, s := range steps {
		if s.Type != "" {
			seen[s.Type] = struct{}{}
		}
	}
	keys := make([]string, 0, len(seen))
	for k := range seen {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	res := make([]any, len(keys))
	for i, k := range keys {
		res[i] = k
	}
	return res
}

// envNames returns the sorted names of an environment map. The values are
// never read.
func envNames(env map[string]json.RawMessage) []any {
	keys := make([]string, 0, len(env))
	for k := range env {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	res := make([]any, len(keys))
	for i, k := range keys {
		res[i] = k
	}
	return res
}

// decodeDocument returns a rule document as a dict. GraphQL's JSON scalar
// arrives either as an object or as a string holding JSON; both decode to the
// same dict. A missing or null document is nil.
func decodeDocument(raw json.RawMessage) (map[string]any, error) {
	if len(raw) == 0 || string(raw) == "null" {
		return nil, nil
	}
	var s string
	if err := json.Unmarshal(raw, &s); err == nil {
		raw = json.RawMessage(s)
	}
	var doc map[string]any
	if err := json.Unmarshal(raw, &doc); err != nil {
		return nil, err
	}
	return doc, nil
}

// ruleValue returns the value part of a rule document, the source and target
// the rule connects and any conditions. A document is {"rule": ..., "value":
// {...}}; a document without a rule key is taken to be the value itself.
func ruleValue(doc map[string]any) map[string]any {
	if doc == nil {
		return nil
	}
	if v, ok := doc["value"].(map[string]any); ok {
		return v
	}
	if _, ok := doc["rule"]; !ok {
		return doc
	}
	return nil
}

// normalizeScopes writes API access token scopes the way the REST API does
// (read_pipelines). GraphQL returns the same scopes as enum names
// (READ_PIPELINES).
func normalizeScopes(scopes []string) []string {
	out := make([]string, 0, len(scopes))
	for _, s := range scopes {
		out = append(out, strings.ToLower(s))
	}
	return out
}

func strSlice(s []string) []any {
	res := make([]any, len(s))
	for i := range s {
		res[i] = s[i]
	}
	return res
}

// dictOrNil returns a map as dict data, or null for a nil map.
func dictOrNil(m map[string]any) *llx.RawData {
	if m == nil {
		return llx.NilData
	}
	return llx.DictData(m)
}

// listOrEmpty returns an index entry as a list field value, never nil.
func listOrEmpty(v []any) []any {
	if v == nil {
		return []any{}
	}
	return v
}
