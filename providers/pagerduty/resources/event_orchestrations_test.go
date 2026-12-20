// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Synthetic: from the documented GET /event_orchestrations example. Its team
// PQYP5MN is not in the documented team list, so the accessor is null.
func TestEventOrchestrations(t *testing.T) {
	r, _ := testRuntime(t, defaultRoutes(t))
	list := r.GetEventOrchestrations()
	require.NoError(t, list.Error)
	require.Len(t, list.Data, 1)
	o := list.Data[0].(*mqlPagerdutyEventOrchestration)
	assert.Equal(t, "b02e973d-9620-4e0a-9edc-00fedf7d4694", o.Id.Data)
	assert.Equal(t, "Shopping Cart Orchestration", o.Name.Data)
	assert.Equal(t, int64(0), o.RouteCount.Data)
	assert.True(t, o.CreatedAt.Data.Equal(time.Date(2021, 11, 18, 16, 42, 1, 0, time.UTC)))
	team := o.GetTeam()
	require.NoError(t, team.Error)
	assert.Nil(t, team.Data)
}
