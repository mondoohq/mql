// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Fixtures: acmeAPI in organization_test.go, built from
// https://api.planetscale.com/v1/openapi-spec.

func TestServiceTokenAccesses(t *testing.T) {
	api := acmeAPI()
	org := testOrg(t, newTestRuntime(t, api))
	tokens := org.GetServiceTokens()
	require.NoError(t, tokens.Error)
	require.Len(t, tokens.Data, 2)

	listed := tokens.Data[0].(*mqlPlanetscaleServiceToken)
	assert.True(t, listed.ExpiresAt.IsNull())
	accesses := listed.GetAccesses()
	require.NoError(t, accesses.Error)
	require.Len(t, accesses.Data, 2)
	assert.Equal(t, 0, api.hitCount("/organizations/acme/service-tokens/st1"), "accesses from the list are not read again")

	onDB := accesses.Data[0].(*mqlPlanetscaleServiceTokenAccess)
	db := onDB.GetDatabase()
	require.NoError(t, db.Error)
	require.NotNil(t, db.Data)
	assert.Equal(t, "app", db.Data.Name.Data)

	assert.Same(t, listed, onDB.ServiceToken.Data)
	assert.Equal(t, "planetscale.serviceTokenAccess/st1/a1", onDB.MqlID())

	onOrg := accesses.Data[1].(*mqlPlanetscaleServiceTokenAccess)
	db = onOrg.GetDatabase()
	require.NoError(t, db.Error)
	assert.Nil(t, db.Data)
	assert.True(t, db.IsNull(), "an access on the organization has no database")

	// A token whose list entry carries null accesses is read on its own.
	unlisted := tokens.Data[1].(*mqlPlanetscaleServiceToken)
	accesses = unlisted.GetAccesses()
	require.NoError(t, accesses.Error)
	require.Len(t, accesses.Data, 1)
	assert.Equal(t, "delete_database", accesses.Data[0].(*mqlPlanetscaleServiceTokenAccess).Permission.Data)
	assert.Equal(t, 1, api.hitCount("/organizations/acme/service-tokens/st2"))
}

func TestServiceTokenAccessSameIDOnTwoTokensStaysDistinct(t *testing.T) {
	// Synthetic: two tokens whose accesses share an ID; no target showed this.
	api := acmeAPI()
	api.bodies["/organizations/acme/service-tokens"] = list(`
		{"id":"st1","service_token_accesses":[{"id":"a1","access":"read_branch"}]},
		{"id":"st2","service_token_accesses":[{"id":"a1","access":"delete_database"}]}`)
	org := testOrg(t, newTestRuntime(t, api))
	tokens := org.GetServiceTokens()
	require.NoError(t, tokens.Error)
	require.Len(t, tokens.Data, 2)

	first := tokens.Data[0].(*mqlPlanetscaleServiceToken).GetAccesses()
	second := tokens.Data[1].(*mqlPlanetscaleServiceToken).GetAccesses()
	require.NoError(t, first.Error)
	require.NoError(t, second.Error)
	assert.Equal(t, "read_branch", first.Data[0].(*mqlPlanetscaleServiceTokenAccess).Permission.Data)
	assert.Equal(t, "delete_database", second.Data[0].(*mqlPlanetscaleServiceTokenAccess).Permission.Data)
}

func TestServiceTokenCreatedBy(t *testing.T) {
	org := testOrg(t, newTestRuntime(t, acmeAPI()))
	tokens := org.GetServiceTokens()
	require.NoError(t, tokens.Error)
	require.Len(t, tokens.Data, 2)

	byUser := tokens.Data[0].(*mqlPlanetscaleServiceToken)
	creator := byUser.GetCreatedBy()
	require.NoError(t, creator.Error)
	require.NotNil(t, creator.Data)
	assert.Equal(t, "u1", creator.Data.UserId.Data)
	assert.Equal(t, "Admin", byUser.CreatedByName.Data)
	assert.Equal(t, "User", byUser.CreatedByType.Data)

	// Synthetic: a token created for another service token has no member.
	byToken := tokens.Data[1].(*mqlPlanetscaleServiceToken)
	creator = byToken.GetCreatedBy()
	require.NoError(t, creator.Error)
	assert.True(t, creator.IsNull())
	assert.Equal(t, "ServiceToken", byToken.CreatedByType.Data)
}
