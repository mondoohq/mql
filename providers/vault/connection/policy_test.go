// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package connection

import (
	"encoding/json"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/llx"
)

func policyFixture(t *testing.T, name string) string {
	t.Helper()
	var res struct {
		Data struct {
			Policy string `json:"policy"`
		} `json:"data"`
	}
	require.NoError(t, json.Unmarshal(readFixture(t, "policy-"+name+".json"), &res))
	require.NotEmpty(t, res.Data.Policy)
	return res.Data.Policy
}

// Measured: a policy Vault 2.2.2 accepted, 2026-12-02.
func TestParsePolicyHCL(t *testing.T) {
	paths, err := ParsePolicy("broad", policyFixture(t, "broad"))
	require.NoError(t, err)
	require.Len(t, paths, 3, "two blocks for one path stay two entries")

	assert.Equal(t, "sys/*", paths[0].Path)
	assert.Equal(t, []string{"create", "read", "update", "delete", "list", "sudo"}, paths[0].Capabilities)
	assert.Empty(t, paths[0].AllowedParameters)

	app := paths[1]
	assert.Equal(t, "secret/data/app/*", app.Path, "the leading slash is dropped, as Vault does")
	assert.Equal(t, []string{"read"}, app.Capabilities, "a repeated capability counts once")
	assert.Equal(t, []string{"version"}, app.RequiredParameters)
	assert.Equal(t, map[string][]any{"version": {"1", "2"}, "*": {}}, app.AllowedParameters)
	assert.Equal(t, map[string][]any{"force": {true}}, app.DeniedParameters)
	assert.Equal(t, Seconds(60), app.MinWrappingTTL, `"1m"`)
	assert.Equal(t, Seconds(3600), app.MaxWrappingTTL, "3600 as a number")

	assert.Equal(t, "secret/data/app/*", paths[2].Path)
	assert.Equal(t, []string{"list"}, paths[2].Capabilities)
}

// Measured: the legacy form on Vault 2.2.2, 2026-12-02.
func TestParsePolicyLegacy(t *testing.T) {
	paths, err := ParsePolicy("legacy", policyFixture(t, "legacy"))
	require.NoError(t, err)
	require.Len(t, paths, 3)
	assert.Equal(t, []string{"create", "read", "update", "delete", "list"}, paths[0].Capabilities, `policy = "write"`)
	assert.Equal(t, []string{"create", "read", "update", "delete", "list", "sudo"}, paths[1].Capabilities, `policy = "sudo"`)
	assert.Equal(t, []string{"deny"}, paths[2].Capabilities, `policy = "deny"`)
}

// Measured: a JSON policy and wrapping TTLs in days on Vault 2.2.2,
// 2026-12-02 (OpenBao 2.7.3 returned the same JSON policy).
func TestParsePolicyJSONAndDays(t *testing.T) {
	paths, err := ParsePolicy("json", policyFixture(t, "json"))
	require.NoError(t, err)
	byPath := map[string]PolicyPath{}
	for _, p := range paths {
		byPath[p.Path] = p
	}
	require.Len(t, byPath, 2)
	assert.Equal(t, []string{"read", "list"}, byPath["sys/policies/acl/*"].Capabilities)
	assert.Equal(t, Seconds(86400), byPath["transit/encrypt/+"].MinWrappingTTL, `"1d"`)

	days, err := ParsePolicy("days", policyFixture(t, "days"))
	require.NoError(t, err)
	require.Len(t, days, 1)
	assert.Equal(t, Seconds(2*86400), days[0].MaxWrappingTTL, `"2d"`)
}

// Synthetic: policies no server would store.
func TestParsePolicyInvalid(t *testing.T) {
	_, err := ParsePolicy("broken", `path "a" { capabilities = [`)
	assert.Equal(t, llx.ErrorKind_ERROR_KIND_MALFORMED_DATA, llx.KindOf(err))
	assert.ErrorContains(t, err, `policy "broken"`)

	_, err = ParsePolicy("ttl", `path "a" { min_wrapping_ttl = "soon" }`)
	assert.ErrorContains(t, err, "min_wrapping_ttl")

	paths, err := ParsePolicy("empty", "")
	require.NoError(t, err)
	assert.Empty(t, paths, "the root policy has no rules")
}
