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

func TestSSHKeyArgs(t *testing.T) {
	// Synthetic: the record shape is from
	// https://www.scaleway.com/en/developers/api/iam/#path-ssh-keys-list-ssh-keys
	// and the public key is the weak RSA key of the sshutil package tests, for
	// which ssh-keygen -l reports 1024 bits. The key has a trailing newline,
	// as a pasted .pub file does. No Scaleway organization was read.
	const publicKey = "ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAAAgQCoLD6eZsS1yipKcW0K/hNtCHoMwz6F6F1s0D/SVyukaruGeHX6QJgmEBfk9HPONBd0kWec1IRhgV8QoqfCswf7M2XhzocBnaxJI+7PjbemY4IwUNtUVsmqkdVz41xFJX8C2toXToI+W1VrUDXe3p4fx/peKvCMQJZR7t6nuZw2YQ== weak-rsa"
	var k iam.SSHKey
	require.NoError(t, json.Unmarshal([]byte(`{
		"id": "7a1f2c7e-9d0b-4c0e-8a55-2f1d7b3c4e90",
		"name": "legacy-deploy",
		"public_key": "`+publicKey+`\n",
		"fingerprint": "1024 MD5:aa:bb:cc:dd:ee:ff:00:11:22:33:44:55:66:77:88:99 weak-rsa (ssh-rsa)",
		"created_at": "2021-05-04T08:30:00Z",
		"updated_at": null,
		"organization_id": "d6b8c9a2-3f44-4c3f-9a33-3c0e1f6a7b21",
		"project_id": "b4bd99e0-b389-11ed-afa1-0242ac120002",
		"disabled": true,
		"srn": "srn:iam::d6b8c9a2-3f44-4c3f-9a33-3c0e1f6a7b21:ssh-key/7a1f2c7e-9d0b-4c0e-8a55-2f1d7b3c4e90"
	}`), &k))
	require.Equal(t, "b4bd99e0-b389-11ed-afa1-0242ac120002", k.ProjectID)

	args := sshKeyArgs(&k)
	assert.Equal(t, "scaleway.iam.sshKey/7a1f2c7e-9d0b-4c0e-8a55-2f1d7b3c4e90", args["__id"].Value)
	assert.Equal(t, "7a1f2c7e-9d0b-4c0e-8a55-2f1d7b3c4e90", args["id"].Value)
	assert.Equal(t, "legacy-deploy", args["name"].Value)
	assert.Equal(t, publicKey, args["publicKey"].Value)
	assert.Equal(t, "1024 MD5:aa:bb:cc:dd:ee:ff:00:11:22:33:44:55:66:77:88:99 weak-rsa (ssh-rsa)", args["fingerprint"].Value)
	assert.Equal(t, "ssh-rsa", args["algorithm"].Value)
	assert.Equal(t, int64(1024), args["bits"].Value)
	assert.Equal(t, true, args["disabled"].Value)
	assert.Equal(t, time.Date(2021, 5, 4, 8, 30, 0, 0, time.UTC), *args["createdAt"].Value.(*time.Time))
	// A key that was never updated has a null update time, not year 1.
	assert.Nil(t, args["updatedAt"].Value)
}

func TestSSHKeyArgsAlgorithm(t *testing.T) {
	// Synthetic: key types other than RSA and a key that does not parse; no
	// target showed this. The Ed25519 key is from the sshutil package tests.
	ed := sshKeyArgs(&iam.SSHKey{
		ID:        "1",
		PublicKey: "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAINv6p/Ml+XjvGXHP8q/YANM+h0rFAeiq8A4eZnk0PBib root@f42c73bfde5f",
	})
	assert.Equal(t, "ssh-ed25519", ed["algorithm"].Value)
	assert.Equal(t, int64(256), ed["bits"].Value)
	assert.Equal(t, false, ed["disabled"].Value)

	// A truncated key reports no algorithm and no size, and the text is kept
	// as registered so it can still be inspected.
	broken := sshKeyArgs(&iam.SSHKey{ID: "2", PublicKey: "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAINv6p/Ml"})
	assert.Equal(t, "", broken["algorithm"].Value)
	assert.Equal(t, int64(0), broken["bits"].Value)
	assert.Equal(t, "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAINv6p/Ml", broken["publicKey"].Value)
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

func TestRuleOrganizationWide(t *testing.T) {
	decode := func(doc string) *iam.Rule {
		var r iam.Rule
		require.NoError(t, json.Unmarshal([]byte(doc), &r))
		return &r
	}

	// Synthetic: rule shapes from https://www.scaleway.com/en/developers/api/iam/#path-rules-list-rules-of-a-given-policy
	// No target showed these.

	// Project-level permission sets on every project of the organization.
	wide := ruleOrganizationWide(decode(`{"id": "r1", "permission_set_names": ["AllProductsFullAccess"],
		"permission_sets_scope_type": "projects", "organization_id": "d6b8c9a2-3f44-4c3f-9a33-3c0e1f6a7b21"}`))
	require.NotNil(t, wide)
	assert.True(t, *wide)

	// Organization-level permission sets.
	wide = ruleOrganizationWide(decode(`{"id": "r2", "permission_set_names": ["IAMManager"],
		"permission_sets_scope_type": "organization", "organization_id": "d6b8c9a2-3f44-4c3f-9a33-3c0e1f6a7b21"}`))
	require.NotNil(t, wide)
	assert.True(t, *wide)

	// A list of projects.
	wide = ruleOrganizationWide(decode(`{"id": "r3", "permission_set_names": ["AllProductsFullAccess"],
		"permission_sets_scope_type": "projects", "project_ids": ["0b8b1a2c-5a51-4f4d-9c3e-2f7a4a1c9e10"]}`))
	require.NotNil(t, wide)
	assert.False(t, *wide)

	// An empty project list is still a project scope.
	wide = ruleOrganizationWide(decode(`{"id": "r4", "permission_sets_scope_type": "projects", "project_ids": []}`))
	require.NotNil(t, wide)
	assert.False(t, *wide)

	// The account root user.
	wide = ruleOrganizationWide(decode(`{"id": "r5", "permission_sets_scope_type": "account_root_user",
		"account_root_user_id": "r00t"}`))
	require.NotNil(t, wide)
	assert.False(t, *wide)

	// No scope in the answer: unknown, never "not organization-wide".
	assert.Nil(t, ruleOrganizationWide(decode(`{"id": "r6", "permission_set_names": ["AllProductsFullAccess"]}`)))
	assert.Nil(t, ruleOrganizationWide(decode(`{"id": "r7", "organization_id": ""}`)))
}

func TestPolicyApplies(t *testing.T) {
	// Synthetic: policy attachments; no target showed these.
	memberOf := []string{"g1", "g2"}

	assert.True(t, policyApplies("u1", "", "u1", nil), "attached to the principal")
	assert.True(t, policyApplies("", "g2", "u1", memberOf), "attached to a group of the principal")
	assert.False(t, policyApplies("u2", "", "u1", memberOf), "attached to another principal")
	assert.False(t, policyApplies("", "g3", "u1", memberOf), "attached to a group the principal is not in")
	assert.False(t, policyApplies("", "", "u1", memberOf), "attached to no principal")
	// A policy of another principal kind has an empty ID of this kind: it
	// must not match a principal without an ID, nor a group list holding "".
	assert.False(t, policyApplies("", "", "", []string{""}))
}

func TestGroupIDs(t *testing.T) {
	// Synthetic: group resources; no target showed these.
	g := func(id string) *mqlScalewayIamGroup {
		grp := &mqlScalewayIamGroup{}
		grp.Id.Data = id
		return grp
	}
	assert.Equal(t, []string{"g1", "g2"}, groupIDs([]any{g("g1"), g(""), g("g2"), "not a group"}))
	assert.Empty(t, groupIDs(nil))
}
