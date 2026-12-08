// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"encoding/json"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Synthetic: every payload is shaped after the Management API's published
// OpenAPI document (the *_Output schemas); no live project backed these tests.

func TestProjectRecordDecodes(t *testing.T) {
	const payload = `{
		"id": "abcdefghijklmnopqrst",
		"ref": "abcdefghijklmnopqrst",
		"organization_id": "tsrqponmlkjihgfedcba",
		"organization_slug": "tsrqponmlkjihgfedcba",
		"name": "production",
		"region": "us-east-1",
		"created_at": "2026-01-02T03:04:05.123456Z",
		"status": "ACTIVE_HEALTHY",
		"database": {"host": "db.abcdefghijklmnopqrst.supabase.co", "version": "17.4.1.054", "postgres_engine": "17", "release_channel": "ga"}
	}`
	var rec projectRecord
	require.NoError(t, json.Unmarshal([]byte(payload), &rec))
	assert.Equal(t, "abcdefghijklmnopqrst", rec.Ref)
	assert.Equal(t, "tsrqponmlkjihgfedcba", rec.OrganizationSlug)
	assert.Equal(t, "ACTIVE_HEALTHY", rec.Status)
	require.NotNil(t, rec.CreatedAt.Time())
	assert.Equal(t, 2026, rec.CreatedAt.Time().Year())
	require.NotNil(t, rec.Database)
	assert.Equal(t, "db.abcdefghijklmnopqrst.supabase.co", rec.Database.Host)
	assert.Equal(t, "17.4.1.054", rec.Database.Version)
	assert.Equal(t, "17", rec.Database.PostgresEngine)
	assert.Equal(t, "ga", rec.Database.ReleaseChannel)
}

func TestAbsentTimestampIsNil(t *testing.T) {
	var rec struct {
		A apiTime `json:"a"`
		B apiTime `json:"b"`
		C apiTime `json:"c"`
	}
	require.NoError(t, json.Unmarshal([]byte(`{"a": null, "b": ""}`), &rec))
	assert.Nil(t, rec.A.Time())
	assert.Nil(t, rec.B.Time())
	assert.Nil(t, rec.C.Time())

	assert.Nil(t, parseAPITime("yesterday"))
	assert.NotNil(t, parseAPITime("2026-01-02T03:04:05"))
}

func TestAdvisorLintDecodes(t *testing.T) {
	const payload = `{"lints": [{
		"name": "rls_disabled_in_public",
		"title": "RLS Disabled in Public",
		"level": "ERROR",
		"facing": "EXTERNAL",
		"categories": ["SECURITY"],
		"description": "Detects cases where row level security (RLS) has not been enabled on tables in schemas exposed to PostgREST",
		"detail": "Table public.profiles is public, but RLS has not been enabled.",
		"remediation": "https://supabase.com/docs/guides/database/database-linter?lint=0013_rls_disabled_in_public",
		"metadata": {"schema": "public", "name": "profiles", "type": "table"},
		"cache_key": "rls_disabled_in_public_public_profiles"
	}]}`
	var rec advisorsRecord
	require.NoError(t, json.Unmarshal([]byte(payload), &rec))
	require.Len(t, rec.Lints, 1)
	lint := rec.Lints[0]
	assert.Equal(t, "rls_disabled_in_public", lint.Name)
	assert.Equal(t, "ERROR", lint.Level)
	assert.Equal(t, "EXTERNAL", lint.Facing)
	assert.Equal(t, []string{"SECURITY"}, lint.Categories)
	assert.Equal(t, "rls_disabled_in_public_public_profiles", lint.CacheKey)
	assert.Equal(t, "profiles", lint.Metadata["name"])
}

func TestBucketDecodes(t *testing.T) {
	const payload = `[{"id":"avatars","name":"avatars","owner":"","created_at":"2026-01-02T03:04:05Z","updated_at":"2026-01-02T03:04:05Z","public":true}]`
	var recs []bucketRecord
	require.NoError(t, json.Unmarshal([]byte(payload), &recs))
	require.Len(t, recs, 1)
	assert.True(t, recs[0].Public)
	assert.Equal(t, "avatars", recs[0].Name)
}

func TestApiKeyRecordNeverHoldsSecrets(t *testing.T) {
	const payload = `[
		{"api_key":"sb_secret_SHOULD_NOT_BE_READ","id":"5e7f","type":"secret","prefix":"sb_secret_","name":"backend","description":"server key","hash":"deadbeef","inserted_at":"2026-01-02T03:04:05Z","updated_at":null},
		{"api_key":"eyJhbGciOi.SHOULD.NOT","id":null,"type":"legacy","name":"service_role"}
	]`
	var recs []apiKeyRecord
	require.NoError(t, json.Unmarshal([]byte(payload), &recs))
	require.Len(t, recs, 2)
	assert.Equal(t, "5e7f", derefString(recs[0].ID))
	assert.Equal(t, "secret", derefString(recs[0].Type))
	assert.Equal(t, "server key", derefString(recs[0].Description))
	assert.NotNil(t, recs[0].InsertedAt.Time())
	assert.Nil(t, recs[0].UpdatedAt.Time())
	assert.Equal(t, "", derefString(recs[1].ID))
	assert.Equal(t, "legacy", derefString(recs[1].Type))

	// Re-encoding the decoded records must not carry the key or its hash.
	out, err := json.Marshal(recs)
	require.NoError(t, err)
	assert.NotContains(t, string(out), "SHOULD")
	assert.NotContains(t, string(out), "deadbeef")
}

func TestSplitList(t *testing.T) {
	assert.Equal(t, []string{}, splitList(""))
	assert.Equal(t, []string{}, splitList(" , "))
	assert.Equal(t, []string{"a", "b"}, splitList("a, ,b"))
}

func TestApiKeySecretJwtTemplateDecodes(t *testing.T) {
	var recs []apiKeyRecord
	require.NoError(t, json.Unmarshal([]byte(`[{"name":"backend","type":"secret","secret_jwt_template":{"role":"service_role"}},{"name":"web","type":"publishable","secret_jwt_template":null}]`), &recs))
	require.Len(t, recs, 2)
	assert.Equal(t, "service_role", recs[0].SecretJwtTemplate["role"])
	assert.Nil(t, dictOrNil(recs[1].SecretJwtTemplate))
}

func TestBranchRecordDecodes(t *testing.T) {
	const payload = `[{"id":"0f1e","name":"feature-x","project_ref":"bcdefghijklmnopqrstu","parent_project_ref":"abcdefghijklmnopqrst","is_default":false,"git_branch":"feature/x","pr_number":42,"persistent":false,"status":"MIGRATIONS_PASSED","with_data":true,"preview_project_status":"ACTIVE_HEALTHY","created_at":"2026-01-02T03:04:05Z","updated_at":"2026-01-03T03:04:05Z"}]`
	var recs []branchRecord
	require.NoError(t, json.Unmarshal([]byte(payload), &recs))
	require.Len(t, recs, 1)
	rec := recs[0]
	assert.Equal(t, "bcdefghijklmnopqrstu", rec.ProjectRef)
	assert.Equal(t, "feature/x", rec.GitBranch)
	require.NotNil(t, rec.PrNumber)
	assert.Equal(t, int64(42), *rec.PrNumber)
	assert.True(t, rec.WithData)
	assert.Equal(t, "ACTIVE_HEALTHY", rec.PreviewProjectStatus)
}

func TestEdgeFunctionRecordDecodes(t *testing.T) {
	const payload = `[{"id":"9a8b","slug":"hello","name":"hello","status":"ACTIVE","version":3,"created_at":1767323045000,"updated_at":1767323045,"verify_jwt":false,"import_map":false,"entrypoint_path":"file:///src/index.ts"},{"id":"7c6d","slug":"b","name":"b","status":"ACTIVE","version":1,"created_at":0,"updated_at":0}]`
	var recs []edgeFunctionRecord
	require.NoError(t, json.Unmarshal([]byte(payload), &recs))
	require.Len(t, recs, 2)
	require.NotNil(t, recs[0].VerifyJwt)
	assert.False(t, *recs[0].VerifyJwt)
	// verify_jwt absent stays unknown rather than reading as false.
	assert.Nil(t, recs[1].VerifyJwt)

	ms := epochTime(recs[0].CreatedAt)
	sec := epochTime(recs[0].UpdatedAt)
	require.NotNil(t, ms)
	require.NotNil(t, sec)
	assert.Equal(t, 2026, ms.Year())
	assert.True(t, ms.Equal(*sec), "milliseconds and seconds of the same instant must agree")
	assert.Nil(t, epochTime(recs[1].CreatedAt))
}

func TestEdgeFunctionSecretRecordNeverHoldsValue(t *testing.T) {
	var recs []edgeFunctionSecretRecord
	require.NoError(t, json.Unmarshal([]byte(`[{"name":"STRIPE_KEY","value":"SHOULD_NOT_BE_READ","updated_at":"2026-01-02T03:04:05Z"}]`), &recs))
	require.Len(t, recs, 1)
	assert.Equal(t, "STRIPE_KEY", recs[0].Name)
	assert.NotNil(t, recs[0].UpdatedAt.Time())
	out, err := json.Marshal(recs)
	require.NoError(t, err)
	assert.NotContains(t, string(out), "SHOULD_NOT_BE_READ")
}

func TestThirdPartyAuthRecordDecodes(t *testing.T) {
	var recs []thirdPartyAuthRecord
	require.NoError(t, json.Unmarshal([]byte(`[{"id":"1a2b","type":"clerk","oidc_issuer_url":"https://clerk.example.com","jwks_url":null,"custom_jwks":null,"resolved_jwks":{"keys":[]},"inserted_at":"2026-01-02T03:04:05Z","updated_at":"2026-01-02T03:04:05Z","resolved_at":null}]`), &recs))
	require.Len(t, recs, 1)
	assert.Equal(t, "clerk", recs[0].Type)
	assert.Equal(t, "https://clerk.example.com", derefString(recs[0].OidcIssuerURL))
	assert.Equal(t, "", derefString(recs[0].JwksURL))
	assert.Nil(t, recs[0].ResolvedAt.Time())
}

func TestNetworkBansRecordDecodes(t *testing.T) {
	var rec networkBansRecord
	require.NoError(t, json.Unmarshal([]byte(`{"banned_ipv4_addresses":["192.0.2.10","198.51.100.4"]}`), &rec))
	assert.Equal(t, []string{"192.0.2.10", "198.51.100.4"}, rec.BannedIpv4Addresses)
}
