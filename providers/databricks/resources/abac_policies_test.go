// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"encoding/json"
	"testing"

	"github.com/databricks/databricks-sdk-go/service/catalog"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func decodePolicy(t *testing.T, body string) catalog.PolicyInfo {
	t.Helper()
	var p catalog.PolicyInfo
	require.NoError(t, json.Unmarshal([]byte(body), &p))
	return p
}

// Synthetic: policies shaped after the Unity Catalog policies API's PolicyInfo
// struct tags; no workspace was scanned.
func TestPolicyFields(t *testing.T) {
	t.Run("column mask policy", func(t *testing.T) {
		p := decodePolicy(t, `{
			"id": "pol-1",
			"name": "mask-ssn",
			"policy_type": "POLICY_TYPE_COLUMN_MASK",
			"on_securable_type": "CATALOG",
			"on_securable_fullname": "main",
			"for_securable_type": "TABLE",
			"to_principals": ["analysts"],
			"except_principals": ["pii-admins"],
			"when_condition": "hasTag('pii')",
			"match_columns": [{"alias": "ssn", "condition": "hasTagValue('pii', 'ssn')"}],
			"governed_tags": [{"tag_key": "pii", "tag_value": "ssn"}, {"tag_key": "region"}],
			"column_mask": {
				"function_name": "main.sec.mask_ssn",
				"on_column": "ssn",
				"using": [{"alias": "ssn"}, {"constant": ""}]
			},
			"created_at": 1785110400000,
			"created_by": "admin@example.com"
		}`)
		got := plainValues(policyFields(p))

		assert.Equal(t, "databricks.policy/pol-1", got["__id"])
		assert.Equal(t, "POLICY_TYPE_COLUMN_MASK", got["policyType"])
		assert.Equal(t, "CATALOG", got["onSecurableType"])
		assert.Equal(t, "main", got["onSecurableFullName"])
		assert.Equal(t, "TABLE", got["forSecurableType"])
		assert.Equal(t, []any{"analysts"}, got["toPrincipals"])
		assert.Equal(t, []any{"pii-admins"}, got["exceptPrincipals"])
		assert.Equal(t, "hasTag('pii')", got["whenCondition"])
		assert.Equal(t, []any{map[string]any{"alias": "ssn", "condition": "hasTagValue('pii', 'ssn')"}}, got["matchColumns"])
		assert.Equal(t, []any{
			map[string]any{"tagKey": "pii", "tagValue": "ssn"},
			map[string]any{"tagKey": "region"},
		}, got["governedTags"])
		assert.Equal(t, "ssn", got["maskedColumn"])
		assert.Equal(t, []any{
			map[string]any{"alias": "ssn"},
			map[string]any{"constant": ""},
		}, got["functionArguments"], "an explicit empty constant is an argument, not an absent one")
		assert.Equal(t, []any{}, got["grantedPrivileges"])
		assert.Equal(t, []any{}, got["deniedPrivileges"])
		assert.Equal(t, "", got["serviceMode"])
		assert.Nil(t, got["serviceRank"])
		assert.Equal(t, "", got["serviceEvaluator"])
		assert.NotNil(t, got["createdAt"])
		assert.Nil(t, got["updatedAt"])
		assert.Equal(t, "main.sec.mask_ssn", policyFunctionName(p))
	})

	t.Run("row filter policy names its function", func(t *testing.T) {
		p := decodePolicy(t, `{"id":"pol-2","policy_type":"POLICY_TYPE_ROW_FILTER","row_filter":{"function_name":"main.sec.region_filter","using":[{"constant":"EU"}]}}`)
		assert.Equal(t, "main.sec.region_filter", policyFunctionName(p))
		got := plainValues(policyFields(p))
		assert.Equal(t, "", got["maskedColumn"])
		assert.Equal(t, []any{map[string]any{"constant": "EU"}}, got["functionArguments"])
	})

	t.Run("grant and deny policies list their privileges", func(t *testing.T) {
		grant := plainValues(policyFields(decodePolicy(t, `{"id":"g","policy_type":"POLICY_TYPE_GRANT","grant":{"privileges":["SELECT","USE_SCHEMA"]}}`)))
		assert.Equal(t, []any{"SELECT", "USE_SCHEMA"}, grant["grantedPrivileges"])
		assert.Equal(t, []any{}, grant["deniedPrivileges"])

		deny := decodePolicy(t, `{"id":"d","policy_type":"POLICY_TYPE_DENY","deny":{"privileges":["MODIFY"]}}`)
		got := plainValues(policyFields(deny))
		assert.Equal(t, []any{"MODIFY"}, got["deniedPrivileges"])
		assert.Equal(t, []any{}, got["grantedPrivileges"])
		assert.Equal(t, "", policyFunctionName(deny))
	})

	t.Run("service policy maps mode, phases, rank and evaluator", func(t *testing.T) {
		p := decodePolicy(t, `{"id":"s","policy_type":"POLICY_TYPE_SERVICE","service":{"mode":"ENFORCE","phases":["PRE_CALL","POST_CALL"],"rank":5,"custom":{"sql_function":{"function_name":"main.sec.guard"}}}}`)
		got := plainValues(policyFields(p))
		assert.Equal(t, "ENFORCE", got["serviceMode"])
		assert.Equal(t, []any{"PRE_CALL", "POST_CALL"}, got["servicePhases"])
		assert.Equal(t, int64(5), got["serviceRank"])
		assert.Equal(t, "custom_sql_function", got["serviceEvaluator"])
	})
}

// Synthetic: one evaluator per service policy kind; no workspace was scanned.
func TestServiceEvaluatorOf(t *testing.T) {
	tests := []struct {
		body string
		want string
	}{
		{`{"mode":"LOG","builtin":{"llm_judge":{}}}`, "builtin_llm_judge"},
		{`{"mode":"LOG","builtin":{"sensitive_data":{}}}`, "builtin_sensitive_data"},
		{`{"mode":"LOG","custom":{"llm_judge":{}}}`, "custom_llm_judge"},
		{`{"mode":"LOG","custom":{"python_function":{}}}`, "custom_python_function"},
		{`{"mode":"LOG","custom":{"sql_function":{}}}`, "custom_sql_function"},
		{`{"mode":"LOG","external":{"connection_name":"connections/main.sec.guard"}}`, "external"},
		{`{"mode":"LOG"}`, ""},
	}
	for _, tc := range tests {
		var s catalog.ServiceOptions
		require.NoError(t, json.Unmarshal([]byte(tc.body), &s))
		assert.Equal(t, tc.want, serviceEvaluatorOf(&s), tc.body)
	}
	assert.Equal(t, "", serviceEvaluatorOf(nil))
}
