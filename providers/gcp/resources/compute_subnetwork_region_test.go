// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"google.golang.org/api/compute/v1"
)

// An auto-mode network has subnets in regions that regions.list does not
// return for the project. subnetwork.region must still name the region.
func TestSubnetworkRegionNotInRegionList(t *testing.T) {
	env := setupTestEnv(t)
	svc := newTestComputeService(t, env)
	listed, err := newMqlRegion(env.Runtime, testProjectId, &compute.Region{Id: 1000, Name: "us-central1", Status: "UP"})
	require.NoError(t, err)
	svc.Regions = plugin.TValue[[]any]{Data: []any{listed}, State: plugin.StateIsSet}

	subnet := func(regionUrl string) *mqlGcpProjectComputeServiceSubnetwork {
		s := &mqlGcpProjectComputeServiceSubnetwork{MqlRuntime: env.Runtime}
		s.ProjectId = plugin.TValue[string]{Data: testProjectId, State: plugin.StateIsSet}
		s.cacheRegionUrl = regionUrl
		return s
	}

	t.Run("listed region", func(t *testing.T) {
		r, err := subnet("https://www.googleapis.com/compute/v1/projects/test-project/regions/us-central1").region()
		require.NoError(t, err)
		require.NotNil(t, r)
		assert.Equal(t, "us-central1", r.Name.Data)
		assert.Equal(t, "UP", r.Status.Data)
	})

	t.Run("region missing from the list", func(t *testing.T) {
		r, err := subnet("https://www.googleapis.com/compute/v1/projects/test-project/regions/us-east7").region()
		require.NoError(t, err)
		require.NotNil(t, r)
		assert.Equal(t, "us-east7", r.Name.Data)
		assert.True(t, r.Status.IsNull())
	})

	t.Run("no region url", func(t *testing.T) {
		r, err := subnet("").region()
		require.NoError(t, err)
		assert.Nil(t, r)
	})
}
