// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"encoding/json"
	"regexp"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Synthetic: rows shaped after the column list of tablesQuery and
// policiesQuery. The read-only query endpoint documents no response schema, so
// both the JSON-array and the text renderings of an array column are covered;
// no live project backed these tests.

func TestTableRowDecodes(t *testing.T) {
	const payload = `[
		{"schema":"public","name":"documents","oid":"16523","relkind":"r","rls_enabled":false,"rls_forced":false,
		 "anon_privileges":["DELETE","INSERT","SELECT"],"authenticated_privileges":[],"vector_columns":["embedding"]},
		{"schema":"public","name":"events","oid":16600,"relkind":"p","rls_enabled":true,"rls_forced":true,
		 "anon_privileges":"[\"SELECT\"]","authenticated_privileges":null,"vector_columns":"{}"}
	]`
	var rows []tableRow
	require.NoError(t, json.Unmarshal([]byte(payload), &rows))
	require.Len(t, rows, 2)

	assert.Equal(t, int64(16523), int64(rows[0].Oid))
	assert.False(t, rows[0].RLSEnabled)
	assert.Equal(t, []string{"DELETE", "INSERT", "SELECT"}, []string(rows[0].AnonPrivileges))
	assert.Equal(t, []string{"embedding"}, []string(rows[0].VectorColumns))
	assert.Equal(t, "table", relKindDesc(rows[0].RelKind))

	assert.Equal(t, int64(16600), int64(rows[1].Oid))
	assert.True(t, rows[1].RLSEnabled)
	assert.True(t, rows[1].RLSForced)
	assert.Equal(t, []string{"SELECT"}, []string(rows[1].AnonPrivileges))
	assert.Equal(t, []string{}, []string(rows[1].AuthenticatedPrivileges))
	assert.Equal(t, []string{}, []string(rows[1].VectorColumns))
	assert.Equal(t, "partitionedTable", relKindDesc(rows[1].RelKind))
}

func TestPolicyRowDecodes(t *testing.T) {
	const payload = `[
		{"table_oid":"16523","name":"anyone can insert","command":"a","permissive":true,"roles":["anon","authenticated"],"using_expression":"","check_expression":"true"},
		{"table_oid":"16523","name":"owner reads","command":"r","permissive":true,"roles":"{authenticated}","using_expression":"(( SELECT auth.uid() AS uid) = user_id)","check_expression":""},
		{"table_oid":"16600","name":"all","command":"*","permissive":false,"roles":"{PUBLIC,\"my role\"}","using_expression":"true","check_expression":""}
	]`
	var rows []policyRow
	require.NoError(t, json.Unmarshal([]byte(payload), &rows))
	require.Len(t, rows, 3)

	assert.Equal(t, []string{"anon", "authenticated"}, []string(rows[0].Roles))
	assert.Equal(t, "INSERT", policyCommandDesc(rows[0].Command))
	assert.Equal(t, "true", rows[0].CheckExpression)
	assert.Equal(t, []string{"authenticated"}, []string(rows[1].Roles))
	assert.Equal(t, "SELECT", policyCommandDesc(rows[1].Command))
	assert.Equal(t, []string{"PUBLIC", "my role"}, []string(rows[2].Roles))
	assert.Equal(t, "ALL", policyCommandDesc(rows[2].Command))
	assert.False(t, rows[2].Permissive)

	grouped := groupPolicies(rows)
	assert.Len(t, grouped[16523], 2)
	assert.Len(t, grouped[16600], 1)
	assert.Empty(t, grouped[1])
}

func TestPolicyCommandDesc(t *testing.T) {
	for code, want := range map[string]string{"*": "ALL", "r": "SELECT", "a": "INSERT", "w": "UPDATE", "d": "DELETE", "x": "x"} {
		assert.Equal(t, want, policyCommandDesc(code))
	}
}

func TestFlexIntRejectsGarbage(t *testing.T) {
	var v flexInt
	assert.Error(t, json.Unmarshal([]byte(`"abc"`), &v))
}

// The queries must only read the catalog: every relation they name lives in
// pg_catalog, and no statement other than a single SELECT is sent.
func TestCatalogQueriesOnlyReadCatalog(t *testing.T) {
	relation := regexp.MustCompile(`(?i)\b(?:FROM|JOIN)\s+([a-z_\.]+)`)
	for name, q := range map[string]string{"tables": tablesQuery, "policies": policiesQuery} {
		assert.True(t, strings.HasPrefix(strings.TrimSpace(q), "SELECT"), name)
		assert.NotContains(t, q, ";", name)
		for _, m := range relation.FindAllStringSubmatch(q, -1) {
			assert.True(t, strings.HasPrefix(m[1], "pg_catalog."), "%s query reads %s", name, m[1])
		}
		for _, verb := range []string{"INSERT ", "UPDATE ", "DELETE ", "ALTER ", "CREATE ", "DROP ", "GRANT "} {
			assert.NotContains(t, strings.ToUpper(q), verb, name)
		}
	}
}
