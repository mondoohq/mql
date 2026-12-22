// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	hfmodels "go.mondoo.com/mql/providers/huggingface/internal/huggingface-hub-go/models"
)

// Synthetic: tokens shaped after GET
// /api/organizations/{name}/service-accounts/{serviceAccountId} in the Hub
// OpenAPI document; no live account was checked.
func TestServiceAccountTokenArgs(t *testing.T) {
	yes := true
	args := serviceAccountTokenArgs(hfmodels.ServiceAccountToken{
		ID: "t1", DisplayName: "eval", Role: "fineGrained", Expiration: "2027-01-01T00:00:00.000Z",
		Permissions: []string{"job.write"}, RepoIDs: []string{"r1"}, RepoPermissions: []string{"repo.write"},
		ResourceGroupIDs: []string{"g1"}, ResourceGroupPermissions: []string{"repo.content.read"},
		EndpointPatterns: []string{"prod-*"}, SkipNetworkSecurity: &yes,
	})
	assert.Equal(t, new(time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC)), args["expiresAt"].Value)
	assert.Equal(t, []any{"job.write"}, args["permissions"].Value)
	assert.Equal(t, []any{"r1"}, args["repositoryIds"].Value)
	assert.Equal(t, []any{"repo.write"}, args["repositoryPermissions"].Value)
	assert.Equal(t, []any{"g1"}, args["resourceGroupIds"].Value)
	assert.Equal(t, []any{"repo.content.read"}, args["resourceGroupPermissions"].Value)
	assert.Equal(t, []any{"prod-*"}, args["endpointPatterns"].Value)
	assert.Equal(t, true, args["networkSecuritySkipped"].Value)

	bare := serviceAccountTokenArgs(hfmodels.ServiceAccountToken{ID: "t2"})
	assert.Nil(t, bare["expiresAt"].Value, "a token that never expires has no expiry, not year 1")
	assert.Nil(t, bare["lastUsedAt"].Value)
	assert.Nil(t, bare["networkSecuritySkipped"].Value)
	assert.Nil(t, bare["canReadGatedRepos"].Value)
}
