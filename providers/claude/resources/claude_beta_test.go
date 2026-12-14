// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"encoding/json"
	"testing"
	"time"

	"github.com/anthropics/anthropic-sdk-go/v2"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/utils/syncx"
)

func decodeUserProfile(t *testing.T, payload string) anthropic.UserProfile {
	t.Helper()
	var p anthropic.UserProfile
	require.NoError(t, json.Unmarshal([]byte(payload), &p))
	return p
}

// Synthetic: payload shaped after the SDK's UserProfile type; no live
// organization was available.
//
// The generally available endpoint moved the platform's reference and the
// onboarding time under external_user_details. The shipped externalId and
// externalUserOnboardedAt fields must keep reading those values; reading the
// old top-level keys would leave both empty on every profile.
func TestUserProfileArgsReadsExternalUserDetails(t *testing.T) {
	p := decodeUserProfile(t, `{
		"id": "uprof_0001",
		"type": "user_profile",
		"name": "Example Corp",
		"access_type": "passthrough",
		"created_at": "2026-09-01T10:00:00Z",
		"updated_at": "2026-10-01T10:00:00Z",
		"metadata": {},
		"enforcement_status": "restricted",
		"enforcement_actions": [],
		"programs": {},
		"external_user_details": {
			"account_status": "active",
			"country": "US",
			"email_hash": null,
			"entity_type": "business",
			"name_hash": null,
			"onboarded_at": "2025-12-24T08:30:00Z",
			"reference_id": "cust-42"
		}
	}`)

	args := userProfileArgs(p)
	assert.Equal(t, "cust-42", args["externalId"].Value)
	assert.Equal(t, time.Date(2025, 12, 24, 8, 30, 0, 0, time.UTC), *(args["externalUserOnboardedAt"].Value.(*time.Time)))
	assert.Equal(t, "passthrough", args["accessType"].Value)
	assert.Equal(t, "restricted", args["enforcementStatus"].Value)
	assert.Nil(t, args["relationship"].Value)
	assert.Equal(t, "active", args["externalAccountStatus"].Value)
	assert.Equal(t, "US", args["externalCountry"].Value)
	assert.Equal(t, "business", args["externalEntityType"].Value)
}

// Synthetic: a profile the platform has not filled in yet. A missing
// onboarding time must read null, not 1 January year 1, and a response
// without an enforcement status must not report one.
func TestUserProfileArgsAbsentValuesReadNull(t *testing.T) {
	p := decodeUserProfile(t, `{
		"id": "uprof_0002",
		"type": "user_profile",
		"name": null,
		"created_at": "2026-09-01T10:00:00Z",
		"updated_at": "2026-09-01T10:00:00Z",
		"external_user_details": {
			"account_status": null,
			"country": null,
			"email_hash": null,
			"entity_type": null,
			"name_hash": null,
			"onboarded_at": null,
			"reference_id": null
		}
	}`)

	args := userProfileArgs(p)
	assert.Nil(t, args["externalUserOnboardedAt"].Value)
	assert.Nil(t, args["enforcementStatus"].Value)
	assert.Nil(t, args["accessType"].Value)
	assert.Nil(t, args["externalAccountStatus"].Value)
	assert.Nil(t, args["externalCountry"].Value)
	assert.Nil(t, args["externalEntityType"].Value)
}

// Synthetic: a retrieved profile, shaped after the API reference, active in
// the Cyber Verification Program with one active tier, and a list response
// for the same profile, which reports the tiers as {} and the Enterprise
// Frontier Safeguards program as null.
func TestUserProfilePrograms(t *testing.T) {
	retrieved := decodeAPI[anthropic.UserProfilePrograms](t, `{
		"cyber": {
			"status": "active",
			"requirements": {"data_retention": true, "human_review": false},
			"tiers": {"a": {"status": "active"}, "b": {"status": "inactive"}, "c": {"status": "inactive"}}
		},
		"efs": {
			"status": "active",
			"features": {"cmek": {"status": "active"}, "storage": {"status": "inactive"}}
		}
	}`)

	status, ok := cyberProgramStatus(retrieved)
	assert.True(t, ok)
	assert.Equal(t, "active", status)
	assert.Equal(t, map[string]any{"a": "active", "b": "inactive", "c": "inactive"}, cyberProgramTiers(retrieved))
	status, ok = efsProgramStatus(retrieved)
	assert.True(t, ok)
	assert.Equal(t, "active", status)
	assert.Equal(t, map[string]any{"cmek": "active", "storage": "inactive"}, efsProgramFeatures(retrieved))

	listed := decodeAPI[anthropic.UserProfilePrograms](t, `{
		"cyber": {"status": "active", "requirements": null, "tiers": {}},
		"efs": null
	}`)

	// {} does not mean every tier is inactive, so it reads null.
	assert.Nil(t, cyberProgramTiers(listed))
	_, ok = efsProgramStatus(listed)
	assert.False(t, ok)
	assert.Nil(t, efsProgramFeatures(listed))

	none := decodeAPI[anthropic.UserProfilePrograms](t, `{"cyber": null, "efs": null}`)
	_, ok = cyberProgramStatus(none)
	assert.False(t, ok)
}

// Synthetic: a profile read with the attestation beta header, shaped after
// the API reference, holding one attestation of each type.
func TestPolicyAttestationArgs(t *testing.T) {
	p := decodeAPI[anthropic.BetaUserProfile](t, `{
		"id": "uprof_01",
		"policy_attestations": {
			"efs_edc_20261119": {"type": "list", "eligibility_list_id": "elst_01"},
			"efs_cyber_20261201": {"type": "policy"},
			"efs_legacy": {"type": "unspecified"}
		}
	}`)
	require.Len(t, p.PolicyAttestations, 3)

	list := policyAttestationArgs("uprof_01", "efs_edc_20261119", p.PolicyAttestations["efs_edc_20261119"])
	assert.Equal(t, "efs_edc_20261119", list["key"].Value)
	assert.Equal(t, "list", list["type"].Value)
	assert.Equal(t, "elst_01", list["eligibilityListId"].Value)

	policy := policyAttestationArgs("uprof_01", "efs_cyber_20261201", p.PolicyAttestations["efs_cyber_20261201"])
	assert.Equal(t, "policy", policy["type"].Value)
	assert.Nil(t, policy["eligibilityListId"].Value)

	unspecified := policyAttestationArgs("uprof_01", "efs_legacy", p.PolicyAttestations["efs_legacy"])
	assert.Equal(t, "unspecified", unspecified["type"].Value)
	assert.Nil(t, unspecified["eligibilityListId"].Value)

	// The same key on two profiles is two attestations.
	assert.NotEqual(t, list["__id"].Value,
		policyAttestationArgs("uprof_02", "efs_edc_20261119", p.PolicyAttestations["efs_edc_20261119"])["__id"].Value)
	assert.NotEqual(t, list["__id"].Value, policy["__id"].Value)
}

// Synthetic: sessions shaped after the API reference. A session with a
// budget and tracked cost, and one where neither is available yet.
func TestSessionArgs(t *testing.T) {
	s := decodeAPI[anthropic.BetaManagedAgentsSession](t, `{
		"id": "sesn_01",
		"type": "session",
		"title": "nightly triage",
		"status": "idle",
		"environment_id": "env_01",
		"created_at": "2026-11-01T10:00:00Z",
		"updated_at": "2026-11-01T11:00:00Z",
		"archived_at": null,
		"metadata": {"team": "sec"},
		"vault_ids": ["vlt_01"],
		"resources": [],
		"outcome_evaluations": [],
		"agent": {
			"id": "agent_01", "type": "agent", "version": 3, "name": "triage",
			"execution_identity": {"type": "aws_role", "role_arn": "arn:aws:iam::111122223333:role/Triage"}
		},
		"budget": {"type": "limit", "max_list_cost": {"amount": "2500", "currency": "USD"}},
		"async_tools": {"type": "enabled"},
		"stats": {"active_seconds": 120.5, "duration_seconds": 3600},
		"usage": {
			"active_seconds": 100,
			"input_tokens": 1000,
			"output_tokens": 200,
			"cache_read_input_tokens": 50,
			"cache_creation": {"ephemeral_5m_input_tokens": 10, "ephemeral_1h_input_tokens": 5},
			"list_cost": {"amount": "137", "currency": "USD"},
			"server_tool_use": {"web_search_requests": 4, "web_fetch_requests": 0}
		}
	}`)

	args, err := sessionArgs(s)
	require.NoError(t, err)
	assert.Equal(t, int64(3), args["agentVersion"].Value)
	assert.Equal(t, true, args["asyncTools"].Value)
	assert.Equal(t, "aws_role", args["executionIdentityType"].Value)
	assert.Equal(t, "arn:aws:iam::111122223333:role/Triage", args["executionRoleArn"].Value)
	assert.Equal(t, int64(2500), args["budgetAmount"].Value)
	assert.Equal(t, "USD", args["budgetCurrency"].Value)
	assert.Equal(t, int64(137), args["listCost"].Value)
	assert.Equal(t, int64(15), args["cacheCreationInputTokens"].Value)
	assert.Equal(t, int64(4), args["webSearchRequests"].Value)
	// A tracked count of zero is a real zero, not null.
	assert.Equal(t, int64(0), args["webFetchRequests"].Value)
	// The billed duration, not the per-thread sum in stats.
	assert.Equal(t, float64(100), args["activeSeconds"].Value)
	assert.Equal(t, float64(3600), args["durationSeconds"].Value)
	// Synthetic: an unarchived session reads archivedAt as null, not as
	// 1 January year 1, which every `archivedAt < cutoff` would match.
	assert.Nil(t, args["archivedAt"].Value)
	assert.Equal(t, time.Date(2026, 11, 1, 11, 0, 0, 0, time.UTC), args["updatedAt"].Value.(*time.Time).UTC())

	archived := decodeAPI[anthropic.BetaManagedAgentsSession](t, `{
		"id": "sesn_03", "type": "session", "status": "terminated",
		"agent": {"id": "agent_01", "version": 1},
		"archived_at": "2026-11-20T09:30:00Z"
	}`)
	args, err = sessionArgs(archived)
	require.NoError(t, err)
	assert.Equal(t, time.Date(2026, 11, 20, 9, 30, 0, 0, time.UTC), args["archivedAt"].Value.(*time.Time).UTC())

	untracked := decodeAPI[anthropic.BetaManagedAgentsSession](t, `{
		"id": "sesn_02",
		"type": "session",
		"status": "running",
		"agent": {"id": "agent_01", "version": 1, "execution_identity": {"type": "service_account"}},
		"budget": null,
		"usage": {"input_tokens": 0, "output_tokens": 0, "list_cost": null, "server_tool_use": null}
	}`)

	args, err = sessionArgs(untracked)
	require.NoError(t, err)
	assert.Equal(t, "service_account", args["executionIdentityType"].Value)
	assert.Nil(t, args["executionRoleArn"].Value)
	// Synthetic: a session that does not report async_tools reads null, not
	// false.
	assert.Nil(t, args["asyncTools"].Value)
	assert.Nil(t, args["budgetAmount"].Value)
	assert.Nil(t, args["budgetCurrency"].Value)
	assert.Nil(t, args["listCost"].Value)
	assert.Nil(t, args["webSearchRequests"].Value)
	assert.Nil(t, args["webFetchRequests"].Value)
}

// Synthetic: one mounted resource of each kind, shaped after the API
// reference.
func TestSessionResourceArgs(t *testing.T) {
	branch := sessionResourceArgs("sesn_01", decodeAPI[anthropic.BetaManagedAgentsSessionResourceUnion](t, `{
		"id": "sesrsc_01", "type": "github_repository", "mount_path": "/workspace/repo",
		"url": "https://github.com/example/repo", "checkout": {"type": "branch", "name": "main"}
	}`))
	assert.Equal(t, "sesn_01/resource/sesrsc_01", branch["__id"].Value)
	assert.Equal(t, "https://github.com/example/repo", branch["repositoryUrl"].Value)
	assert.Equal(t, "branch", branch["checkoutType"].Value)
	assert.Equal(t, "main", branch["checkoutRef"].Value)
	assert.Nil(t, branch["access"].Value)

	commit := sessionResourceArgs("sesn_01", decodeAPI[anthropic.BetaManagedAgentsSessionResourceUnion](t, `{
		"id": "sesrsc_02", "type": "github_repository", "mount_path": "/workspace/pinned",
		"url": "https://github.com/example/repo", "checkout": {"type": "commit", "sha": "0123abcd"}
	}`))
	assert.Equal(t, "0123abcd", commit["checkoutRef"].Value)

	store := sessionResourceArgs("sesn_01", decodeAPI[anthropic.BetaManagedAgentsSessionResourceUnion](t, `{
		"id": "sesrsc_03", "type": "memory_store", "mount_path": "/mnt/memory/notes",
		"memory_store_id": "memstore_01", "access": "read_write", "name": "notes"
	}`))
	assert.Equal(t, "read_write", store["access"].Value)
	assert.Nil(t, store["repositoryUrl"].Value)
	assert.Nil(t, store["checkoutType"].Value)
	assert.Nil(t, store["checkoutRef"].Value)
}

// Synthetic: one credential of each auth kind, shaped after the API
// reference.
func TestCredentialAuthArgs(t *testing.T) {
	oauth := credentialAuthArgs(decodeAPI[anthropic.BetaManagedAgentsCredentialAuthUnion](t, `{
		"type": "mcp_oauth",
		"mcp_server_url": "https://mcp.example.com/sse",
		"expires_at": "2026-12-31T00:00:00Z",
		"refresh": {
			"client_id": "client-1",
			"token_endpoint": "https://auth.example.com/token",
			"token_endpoint_auth": {"type": "none"},
			"scope": null,
			"resource": null
		}
	}`))
	assert.Equal(t, "mcp_oauth", oauth["authType"].Value)
	assert.Equal(t, "https://mcp.example.com/sse", oauth["mcpServerUrl"].Value)
	assert.NotNil(t, oauth["expiresAt"].Value)
	assert.Equal(t, "https://auth.example.com/token", oauth["oauthTokenEndpoint"].Value)
	assert.Equal(t, "client-1", oauth["oauthClientId"].Value)
	assert.Nil(t, oauth["oauthScope"].Value)
	assert.Nil(t, oauth["secretName"].Value)
	assert.Nil(t, oauth["injectInHeaders"].Value)

	bearer := credentialAuthArgs(decodeAPI[anthropic.BetaManagedAgentsCredentialAuthUnion](t, `{
		"type": "static_bearer", "mcp_server_url": "https://mcp.example.com/sse"
	}`))
	assert.Nil(t, bearer["expiresAt"].Value)
	assert.Nil(t, bearer["oauthTokenEndpoint"].Value)

	env := credentialAuthArgs(decodeAPI[anthropic.BetaManagedAgentsCredentialAuthUnion](t, `{
		"type": "environment_variable",
		"secret_name": "GITHUB_TOKEN",
		"injection_location": {"header": true, "body": false},
		"networking": {"type": "limited", "allowed_hosts": ["api.github.com"]}
	}`))
	assert.Nil(t, env["mcpServerUrl"].Value)
	assert.Equal(t, "GITHUB_TOKEN", env["secretName"].Value)
	assert.Equal(t, true, env["injectInHeaders"].Value)
	// false is a stated value here, not an absent one.
	assert.Equal(t, false, env["injectInBody"].Value)
	assert.Equal(t, "limited", env["networkingType"].Value)
	assert.Equal(t, []any{"api.github.com"}, env["allowedHosts"].Value)
}

// Synthetic: a session-scoped file and an unscoped one.
func TestFileScopeType(t *testing.T) {
	scoped := decodeAPI[anthropic.BetaFileMetadata](t, `{"id": "file_01", "scope": {"type": "session", "id": "sesn_01"}}`)
	assert.Equal(t, "session", fileScopeType(scoped).Value)

	unscoped := decodeAPI[anthropic.BetaFileMetadata](t, `{"id": "file_02", "scope": null}`)
	assert.Nil(t, fileScopeType(unscoped).Value)
}

// Synthetic: one restriction the end user can clear and one ban, with the
// values the SDK documents for each variant.
func TestEnforcementActionArgs(t *testing.T) {
	p := decodeUserProfile(t, `{
		"id": "uprof_0003",
		"type": "user_profile",
		"created_at": "2026-09-01T10:00:00Z",
		"updated_at": "2026-09-01T10:00:00Z",
		"enforcement_status": "banned",
		"enforcement_actions": [
			{
				"id": "enac_0001",
				"type": "restriction",
				"action": "verify",
				"reason": "unsupported_region",
				"opened_at": "2026-10-01T12:00:00Z",
				"expires_at": "2026-11-01T12:00:00Z"
			},
			{
				"id": "enac_0002",
				"type": "ban",
				"action": null,
				"reason": "fraud_or_abuse",
				"opened_at": "2026-10-02T12:00:00Z",
				"expires_at": null
			}
		]
	}`)
	require.Len(t, p.EnforcementActions, 2)

	restriction := enforcementActionArgs(p.ID, p.EnforcementActions[0])
	assert.Equal(t, "uprof_0003/enforcementAction/enac_0001", restriction["__id"].Value)
	assert.Equal(t, "enac_0001", restriction["id"].Value)
	assert.Equal(t, "restriction", restriction["type"].Value)
	assert.Equal(t, "verify", restriction["nextStep"].Value)
	assert.Equal(t, "unsupported_region", restriction["reason"].Value)
	assert.Equal(t, time.Date(2026, 10, 1, 12, 0, 0, 0, time.UTC), *(restriction["openedAt"].Value.(*time.Time)))
	assert.Equal(t, time.Date(2026, 11, 1, 12, 0, 0, 0, time.UTC), *(restriction["expiresAt"].Value.(*time.Time)))

	// A ban has no next step and no end date: both must read null rather
	// than an empty step and a year-1 expiry that an expiry check would read
	// as long past.
	ban := enforcementActionArgs(p.ID, p.EnforcementActions[1])
	assert.Equal(t, "ban", ban["type"].Value)
	assert.Equal(t, "fraud_or_abuse", ban["reason"].Value)
	assert.Nil(t, ban["nextStep"].Value)
	assert.Nil(t, ban["expiresAt"].Value)
}

func workspaceBoundTo(profileID string) *mqlClaudeOrganizationWorkspace {
	return &mqlClaudeOrganizationWorkspace{
		mqlClaudeOrganizationWorkspaceInternal: mqlClaudeOrganizationWorkspaceInternal{cacheUserProfileID: profileID},
	}
}

func externalKeyBoundTo(profileID string) *mqlClaudeOrganizationExternalKey {
	return &mqlClaudeOrganizationExternalKey{
		mqlClaudeOrganizationExternalKeyInternal: mqlClaudeOrganizationExternalKeyInternal{cacheUserProfileID: profileID},
	}
}

// Synthetic: an organization mixing bound and unbound workspaces and keys; no
// live organization was available.
//
// The reverse edges must list only what is tied to the profile. An unbound
// workspace has an empty id, and a profile id that matched it would list every
// shared workspace under every profile.
func TestBoundToUserProfile(t *testing.T) {
	wsA := workspaceBoundTo("uprof_a")
	wsB := workspaceBoundTo("uprof_b")
	wsShared := workspaceBoundTo("")
	keyA := externalKeyBoundTo("uprof_a")
	keyUnbound := externalKeyBoundTo("")

	workspaces := []any{wsA, wsShared, wsB}
	keys := []any{keyUnbound, keyA}

	assert.Equal(t, []any{wsA}, boundToUserProfile(workspaces, "uprof_a"))
	assert.Equal(t, []any{wsB}, boundToUserProfile(workspaces, "uprof_b"))
	assert.Equal(t, []any{keyA}, boundToUserProfile(keys, "uprof_a"))

	// A profile with nothing attached reads as an empty list, not null.
	none := boundToUserProfile(keys, "uprof_b")
	assert.NotNil(t, none)
	assert.Empty(t, none)

	assert.Empty(t, boundToUserProfile(workspaces, ""))
}

// Synthetic: the two documented modes, an absent setting, and a mode the API
// may add later; no live session was read.
func TestAsyncToolsEnabled(t *testing.T) {
	assert.Equal(t, true, asyncToolsEnabled(anthropic.BetaManagedAgentsSessionAsyncToolsUnion{Type: "enabled"}).Value)
	assert.Equal(t, false, asyncToolsEnabled(anthropic.BetaManagedAgentsSessionAsyncToolsUnion{Type: "disabled"}).Value)
	assert.Nil(t, asyncToolsEnabled(anthropic.BetaManagedAgentsSessionAsyncToolsUnion{}).Value)
	assert.Nil(t, asyncToolsEnabled(anthropic.BetaManagedAgentsSessionAsyncToolsUnion{Type: "deferred"}).Value)
}

// Synthetic: custom tools shaped after the agent object in the Managed Agents
// API reference, one with a permission policy and one without; no live agent
// was read.
func TestAgentToolsCustomToolPermissionPolicy(t *testing.T) {
	entries := decodeAPI[[]anthropic.BetaManagedAgentsAgentToolUnion](t, `[
		{
			"type": "custom",
			"name": "deploy",
			"description": "deploys the service",
			"input_schema": {"type": "object", "properties": {}},
			"permission_policy": {"type": "always_allow"}
		},
		{
			"type": "custom",
			"name": "lookup",
			"description": "looks up a ticket",
			"input_schema": {"type": "object"}
		}
	]`)
	runtime := &plugin.Runtime{Resources: &syncx.Map[plugin.Resource]{}}

	toolsets, customTools, err := agentTools(runtime, "agent_01", entries)
	require.NoError(t, err)
	assert.Empty(t, toolsets)
	require.Len(t, customTools, 2)

	deploy := customTools[0].(*mqlClaudeAgentCustomTool)
	assert.Equal(t, "deploy", deploy.Name.Data)
	assert.Equal(t, "always_allow", deploy.PermissionPolicy.Data)

	lookup := customTools[1].(*mqlClaudeAgentCustomTool)
	assert.Equal(t, "lookup", lookup.Name.Data)
	assert.True(t, lookup.PermissionPolicy.IsNull())
}
