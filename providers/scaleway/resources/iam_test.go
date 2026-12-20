// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"encoding/json"
	"testing"
	"time"

	iam "github.com/scaleway/scaleway-sdk-go/api/iam/v1alpha1"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestUserArgs(t *testing.T) {
	// Synthetic: from https://www.scaleway.com/en/developers/api/iam/#path-users-list-users-of-an-organization
	var u iam.User
	require.NoError(t, json.Unmarshal([]byte(`{
		"id": "6ddef8a1-1e04-4bd4-9b56-3e05a1d1a8a3",
		"email": "alice@example.com",
		"username": "alice",
		"first_name": "Alice",
		"last_name": "Martin",
		"locale": "en_US",
		"created_at": "2024-03-01T10:00:00Z",
		"updated_at": "2024-06-01T10:00:00Z",
		"organization_id": "d6b8c9a2-3f44-4c3f-9a33-3c0e1f6a7b21",
		"deletable": true,
		"last_login_at": null,
		"type": "member",
		"two_factor_enabled": true,
		"mfa": false,
		"account_root_user_id": "r00t",
		"tags": ["ops"],
		"locked": true
	}`), &u))

	args := userArgs(&u)
	assert.Equal(t, "alice@example.com", args["email"].Value)
	assert.Equal(t, "Martin", args["lastName"].Value)
	assert.Equal(t, "member", args["type"].Value)
	// mfaEnabled comes from the current mfa field; the deprecated
	// two_factor_enabled disagrees here and must not win.
	assert.Equal(t, false, args["mfaEnabled"].Value)
	assert.Equal(t, true, args["locked"].Value)
	assert.Equal(t, []any{"ops"}, args["tags"].Value)
	// A user who never logged in has a null last login, not year 1.
	assert.Nil(t, args["lastLoginAt"].Value)
	assert.Equal(t, time.Date(2024, 3, 1, 10, 0, 0, 0, time.UTC), *args["createdAt"].Value.(*time.Time))
}

func TestAPIKeyArgs(t *testing.T) {
	// Synthetic: from https://www.scaleway.com/en/developers/api/iam/#path-api-keys-list-api-keys
	// The documented answer carries a secret_key field. A sentinel is put
	// there to prove it is never mapped.
	const sentinel = "SENTINEL"
	var k iam.APIKey
	require.NoError(t, json.Unmarshal([]byte(`{
		"access_key": "SCWXXXXXXXXXXXXXXXXX",
		"secret_key": "`+sentinel+`",
		"application_id": "0c3d7ee8-5f5e-4ae8-a3f4-8c7ea0f2f1c4",
		"description": "terraform",
		"created_at": "2024-01-01T00:00:00Z",
		"updated_at": "2024-01-02T00:00:00Z",
		"expires_at": "2025-01-01T00:00:00Z",
		"default_project_id": "b4bd99e0-b389-11ed-afa1-0242ac120002",
		"editable": true,
		"deletable": true,
		"managed": false,
		"creation_ip": "203.0.113.10"
	}`), &k))

	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	args := apiKeyArgs(&k, now)
	assert.Equal(t, "SCWXXXXXXXXXXXXXXXXX", args["accessKey"].Value)
	assert.Equal(t, "203.0.113.10", args["creationIp"].Value)
	assert.Equal(t, true, args["expired"].Value)
	for name, v := range args {
		assert.NotEqual(t, sentinel, v.Value, "field %s carries the secret key", name)
	}
	assert.NotContains(t, args, "secretKey")
}

func TestAPIKeyExpired(t *testing.T) {
	// Synthetic: expiration edge cases; no target showed this.
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	past := now.Add(-time.Hour)
	future := now.Add(time.Hour)
	assert.False(t, apiKeyExpired(nil, now), "a key without expiration never expires")
	assert.True(t, apiKeyExpired(&past, now))
	assert.True(t, apiKeyExpired(&now, now))
	assert.False(t, apiKeyExpired(&future, now))
}

func TestRuleDecode(t *testing.T) {
	// Synthetic: from https://www.scaleway.com/en/developers/api/iam/#path-rules-list-rules-of-a-given-policy
	var resp iam.ListRulesResponse
	require.NoError(t, json.Unmarshal([]byte(`{
		"rules": [
			{"id": "r1", "permission_set_names": ["InstancesFullAccess"], "permission_sets_scope_type": "projects",
			 "condition": "", "project_ids": ["p1", "p2"], "deny": false},
			{"id": "r2", "permission_set_names": ["IAMManager"], "permission_sets_scope_type": "organization",
			 "condition": "request.ip in [\"203.0.113.0/24\"]", "organization_id": "org", "deny": true}
		],
		"total_count": 2
	}`), &resp))
	require.Len(t, resp.Rules, 2)
	assert.Equal(t, "projects", enumString(resp.Rules[0].PermissionSetsScopeType))
	assert.Equal(t, []string{"p1", "p2"}, *resp.Rules[0].ProjectIDs)
	assert.Nil(t, resp.Rules[0].OrganizationID)
	assert.Equal(t, "org", strPtr(resp.Rules[1].OrganizationID))
	assert.True(t, resp.Rules[1].Deny)
	assert.Nil(t, resp.Rules[1].ProjectIDs)
	assert.Equal(t, "allow", ruleEffect(resp.Rules[0].Deny))
	assert.Equal(t, "deny", ruleEffect(resp.Rules[1].Deny))
}
