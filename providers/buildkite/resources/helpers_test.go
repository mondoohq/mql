// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"encoding/json"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/llx"
)

func ptr[T any](v T) *T { return &v }

// Synthetic: allowlists are stored space-separated (GraphQL
// allowedApiIpAddresses); commas and newlines are accepted too.
func TestSplitAddresses(t *testing.T) {
	assert.Equal(t, []any{}, splitAddresses(nil))
	assert.Equal(t, []any{}, splitAddresses(ptr("")))
	assert.Equal(t, []any{}, splitAddresses(ptr("   ")))
	assert.Equal(t, []any{"192.0.2.0/24"}, splitAddresses(ptr("192.0.2.0/24")))
	assert.Equal(t, []any{"192.0.2.0/24", "198.51.100.7", "203.0.113.0/24"},
		splitAddresses(ptr(" 192.0.2.0/24  198.51.100.7,203.0.113.0/24\n")))
}

func TestSettingReaders(t *testing.T) {
	s := map[string]any{"a": true, "b": false, "c": "code", "d": "true"}
	assert.Equal(t, true, settingBool(s, "a").Value)
	assert.Equal(t, false, settingBool(s, "b").Value)
	// A missing key, or a value of the wrong type, is null rather than false.
	assert.Equal(t, llx.NilData, settingBool(s, "missing"))
	assert.Equal(t, llx.NilData, settingBool(s, "d"))
	assert.Equal(t, llx.NilData, settingBool(nil, "a"))
	assert.Equal(t, "code", settingString(s, "c").Value)
	assert.Equal(t, llx.NilData, settingString(s, "a"))
}

func TestStepTypes(t *testing.T) {
	assert.Equal(t, []any{}, stepTypes(nil))
	assert.Equal(t, []any{"manual", "script", "trigger", "waiter"}, stepTypes([]pipelineStep{
		{Type: "script"}, {Type: "waiter"}, {Type: "script"}, {Type: "trigger"}, {Type: ""}, {Type: "manual"},
	}))
}

func TestEnvNames(t *testing.T) {
	assert.Equal(t, []any{}, envNames(nil))
	assert.Equal(t, []any{"A", "B"}, envNames(map[string]json.RawMessage{"B": nil, "A": nil}))
}

func TestDecodeDocument(t *testing.T) {
	doc, err := decodeDocument(nil)
	require.NoError(t, err)
	assert.Nil(t, doc)
	doc, err = decodeDocument(json.RawMessage("null"))
	require.NoError(t, err)
	assert.Nil(t, doc)

	doc, err = decodeDocument(json.RawMessage(`{"rule":"x"}`))
	require.NoError(t, err)
	assert.Equal(t, "x", doc["rule"])

	doc, err = decodeDocument(json.RawMessage(`"{\"rule\":\"y\"}"`))
	require.NoError(t, err)
	assert.Equal(t, "y", doc["rule"])

	_, err = decodeDocument(json.RawMessage(`"not json"`))
	assert.Error(t, err)
}

func TestDictOrNil(t *testing.T) {
	assert.Equal(t, llx.NilData, dictOrNil(nil))
	assert.Equal(t, map[string]any{"a": 1}, dictOrNil(map[string]any{"a": 1}).Value)
}

// Synthetic: a rule document carries the rule name and its value; no target
// showed this.
func TestRuleValue(t *testing.T) {
	assert.Nil(t, ruleValue(nil))
	assert.Equal(t, map[string]any{"source_pipeline": "s1"},
		ruleValue(map[string]any{"rule": "pipeline.trigger_build.pipeline", "value": map[string]any{"source_pipeline": "s1"}}))
	assert.Nil(t, ruleValue(map[string]any{"rule": "pipeline.trigger_build.pipeline"}))
	assert.Equal(t, map[string]any{"source_pipeline": "s1"}, ruleValue(map[string]any{"source_pipeline": "s1"}))
}

// Synthetic: GraphQL enum and REST spellings of a scope; no target showed this.
func TestNormalizeScopes(t *testing.T) {
	assert.Equal(t, []string{"read_pipelines", "write_builds"}, normalizeScopes([]string{"READ_PIPELINES", "write_builds"}))
	assert.Equal(t, []string{}, normalizeScopes(nil))
}
