// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package models

import (
	"encoding/json"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Synthetic: a service account shaped after GET
// /api/organizations/{name}/service-accounts/{serviceAccountId} in the Hub
// OpenAPI document; no live account was checked.
func TestServiceAccountDecode(t *testing.T) {
	data := []byte(`{"_id":"aaaaaaaaaaaaaaaaaaaaaaaa","user":"acme-ci","name":"Acme CI","email":"acme-ci@example.com",
		"description":"nightly eval","createdAt":"2026-01-01T00:00:00.000Z",
		"accessTokens":[
		 {"_id":"bbbbbbbbbbbbbbbbbbbbbbbb","displayName":"eval","createdAt":"2026-01-02T00:00:00.000Z",
		  "lastUsedAt":"2026-02-01T00:00:00.000Z","expiration":"2027-01-01T00:00:00.000Z","role":"fineGrained",
		  "permissions":["job.write"],"repoIds":["r1"],"repoPermissions":["repo.write"],
		  "resourceGroupIds":["g1"],"resourceGroupPermissions":["repo.content.read"],
		  "userPermissions":["user.gated-repos-requests.write"],"endpointPatterns":["prod-*"],
		  "last4":"wxyz","skipNetworkSecurity":true,"canReadGatedRepos":false,"s3AccessKey":"HFAKSECRET"},
		 {"_id":"cccccccccccccccccccccccc","displayName":"bare","createdAt":"2026-01-02T00:00:00.000Z","role":"read",
		  "permissions":[],"repoIds":[],"repoPermissions":[],"resourceGroupIds":[],"resourceGroupPermissions":[],
		  "userPermissions":[],"endpointPatterns":[]}]}`)

	var sa ServiceAccount
	require.NoError(t, json.Unmarshal(data, &sa))
	assert.Equal(t, "aaaaaaaaaaaaaaaaaaaaaaaa", sa.ID)
	assert.Equal(t, "acme-ci", sa.User)
	assert.Equal(t, "Acme CI", sa.Name)
	assert.Equal(t, "acme-ci@example.com", sa.Email)
	assert.Equal(t, "nightly eval", sa.Description)
	require.Len(t, sa.AccessTokens, 2)

	yes, no := true, false
	assert.Equal(t, ServiceAccountToken{
		ID: "bbbbbbbbbbbbbbbbbbbbbbbb", DisplayName: "eval", Role: "fineGrained",
		CreatedAt: "2026-01-02T00:00:00.000Z", LastUsedAt: "2026-02-01T00:00:00.000Z", Expiration: "2027-01-01T00:00:00.000Z",
		Permissions: []string{"job.write"}, RepoIDs: []string{"r1"}, RepoPermissions: []string{"repo.write"},
		ResourceGroupIDs: []string{"g1"}, ResourceGroupPermissions: []string{"repo.content.read"},
		UserPermissions: []string{"user.gated-repos-requests.write"}, EndpointPatterns: []string{"prod-*"},
		SkipNetworkSecurity: &yes, CanReadGatedRepos: &no,
	}, sa.AccessTokens[0])
	assert.Nil(t, sa.AccessTokens[1].SkipNetworkSecurity)

	// Neither the token suffix nor the S3 access key survives decoding.
	raw, err := json.Marshal(sa)
	require.NoError(t, err)
	assert.NotContains(t, string(raw), "wxyz")
	assert.NotContains(t, string(raw), "HFAKSECRET")
}
