// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Synthetic: from the documented GET /business_services example, which holds
// one business service without a team and one owned by team PQ9K7I8.
func TestBusinessServices(t *testing.T) {
	r, _ := testRuntime(t, defaultRoutes(t))
	list := r.GetBusinessServices()
	require.NoError(t, list.Error)
	require.Len(t, list.Data, 2)

	standalone := list.Data[0].(*mqlPagerdutyBusinessService)
	assert.Equal(t, "P3U7V58", standalone.Id.Data)
	assert.Equal(t, "PagerDuty Admin", standalone.PointOfContact.Data)
	assert.Equal(t, "Very important business function", standalone.Description.Data)
	assert.True(t, standalone.HtmlUrl.IsNull())
	team := standalone.GetTeam()
	require.NoError(t, team.Error)
	assert.Nil(t, team.Data)

	crossTier := list.Data[1].(*mqlPagerdutyBusinessService)
	assert.True(t, crossTier.Description.IsNull())
	team = crossTier.GetTeam()
	require.NoError(t, team.Error)
	require.NotNil(t, team.Data)
	assert.Equal(t, "Engineering", team.Data.Name.Data)
}
