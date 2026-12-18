// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"encoding/json"
	"testing"
	"time"

	"github.com/auth0/go-auth0/v3/management"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestWorkloadIdentityIssuerArgs(t *testing.T) {
	// Synthetic: a CI issuer with two claim mappings; no target showed this.
	var iss management.WorkloadIdentityIssuer
	require.NoError(t, json.Unmarshal([]byte(`{
		"id": "wii_1",
		"display_name": "GitHub Actions",
		"issuer": "https://token.actions.githubusercontent.com",
		"jwks_uri": "https://token.actions.githubusercontent.com/.well-known/jwks",
		"mappings": [
			{"source_claim": "repository", "target_claim": "repo"},
			{"source_claim": "sub", "target_claim": "subject"}
		],
		"created_at": "2026-11-01T10:00:00.000Z",
		"updated_at": "2026-11-02T11:00:00.000Z"
	}`), &iss))
	args := workloadIdentityIssuerArgs(&iss)
	assert.Equal(t, "wii_1", args["id"].Value)
	assert.Equal(t, "GitHub Actions", args["displayName"].Value)
	assert.Equal(t, "https://token.actions.githubusercontent.com", args["issuer"].Value)
	assert.Equal(t, "https://token.actions.githubusercontent.com/.well-known/jwks", args["jwksUri"].Value)
	assert.Equal(t, map[string]any{"repo": "repository", "subject": "sub"}, args["claimMappings"].Value)
	created := args["createdAt"].Value.(*time.Time)
	assert.True(t, created.Equal(time.Date(2026, 11, 1, 10, 0, 0, 0, time.UTC)))
	updated := args["updatedAt"].Value.(*time.Time)
	assert.True(t, updated.Equal(time.Date(2026, 11, 2, 11, 0, 0, 0, time.UTC)))

	// Synthetic: no display name, mappings or timestamps; null and empty.
	var bare management.WorkloadIdentityIssuer
	require.NoError(t, json.Unmarshal([]byte(`{"id": "wii_2", "issuer": "https://x", "jwks_uri": "https://x/jwks", "mappings": []}`), &bare))
	args = workloadIdentityIssuerArgs(&bare)
	assert.Nil(t, args["displayName"].Value)
	assert.Nil(t, args["createdAt"].Value)
	assert.Equal(t, map[string]any{}, args["claimMappings"].Value)
}

func TestClaimMappingsSkipsEmptyTarget(t *testing.T) {
	// Synthetic: a nil entry and an entry with no target claim are dropped; no target showed this.
	got := claimMappings([]*management.WorkloadIdentityIssuerMapping{
		nil,
		{SourceClaim: "aud", TargetClaim: ""},
		{SourceClaim: "sub", TargetClaim: "subject"},
	})
	assert.Equal(t, map[string]any{"subject": "sub"}, got)
}

func TestWorkloadFederation(t *testing.T) {
	// Synthetic: an application trusting an issuer with two claim rules; no target showed this.
	var c management.Client
	require.NoError(t, json.Unmarshal([]byte(`{
		"client_id": "a",
		"client_authentication_methods": {
			"workload_federation": {
				"issuer_id": "wii_1",
				"rules": [
					{"claim": "repo", "pattern": "example/app"},
					{"claim": "ref", "pattern": "refs/heads/*"}
				]
			}
		}
	}`), &c))
	issuerID, rules := workloadFederation(c.ClientAuthenticationMethods)
	require.NotNil(t, issuerID)
	assert.Equal(t, "wii_1", *issuerID)
	assert.Equal(t, []any{
		map[string]any{"claim": "repo", "pattern": "example/app"},
		map[string]any{"claim": "ref", "pattern": "refs/heads/*"},
	}, rules)

	// Synthetic: no workload federation; nil issuer and an empty rule list.
	issuerID, rules = workloadFederation(nil)
	assert.Nil(t, issuerID)
	assert.Equal(t, []any{}, rules)

	var other management.Client
	require.NoError(t, json.Unmarshal([]byte(`{"client_id": "b", "client_authentication_methods": {"private_key_jwt": {"credentials": []}}}`), &other))
	issuerID, rules = workloadFederation(other.ClientAuthenticationMethods)
	assert.Nil(t, issuerID)
	assert.Equal(t, []any{}, rules)

	// Synthetic: an empty issuer_id is treated as no issuer.
	var empty management.Client
	require.NoError(t, json.Unmarshal([]byte(`{"client_id": "c", "client_authentication_methods": {"workload_federation": {"issuer_id": ""}}}`), &empty))
	issuerID, _ = workloadFederation(empty.ClientAuthenticationMethods)
	assert.Nil(t, issuerID)
}
