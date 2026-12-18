// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestAgentPoolsFromFixture(t *testing.T) {
	// Synthetic: from agent_pools.json, see routeAgentPools; the pool, workspace
	// and project IDs are the samples of the API documentation, linked to the
	// workspaces and projects fixtures.
	org, fs := fixtureOrg(t, orgRoutes())

	pools, err := org.agentPools()
	require.NoError(t, err)
	require.Len(t, pools, 1)
	pool := pools[0].(*mqlTfeAgentPool)
	assert.Equal(t, "example-pool", pool.Name.Data)
	assert.Equal(t, int64(3), pool.AgentCount.Data)
	assert.False(t, pool.OrganizationScoped.Data)
	require.NotNil(t, pool.CreatedAt.Data)

	ws, err := pool.workspaces()
	require.NoError(t, err)
	require.Len(t, ws, 1)
	assert.Equal(t, "ws-6jrRyVDv1J8zQMB5", ws[0].(*mqlTfeWorkspace).Id.Data)

	allowed, err := pool.allowedWorkspaces()
	require.NoError(t, err)
	require.Len(t, allowed, 1)
	assert.Equal(t, "ws-2HRvNs49EWPjDqT1", allowed[0].(*mqlTfeWorkspace).Id.Data)

	projects, err := pool.allowedProjects()
	require.NoError(t, err)
	require.Len(t, projects, 1)
	assert.Equal(t, "Default Project", projects[0].(*mqlTfeProject).Name.Data)

	excluded, err := pool.excludedWorkspaces()
	require.NoError(t, err)
	assert.Empty(t, excluded, "a workspace outside the organization's list is left out")

	def, err := org.defaultAgentPool()
	require.NoError(t, err)
	require.NotNil(t, def)
	assert.Same(t, pool, def, "a lookup returns the pool already listed")

	missing, err := agentPoolByID(org.MqlRuntime, "hashicorp", "apool-Unknown")
	require.NoError(t, err)
	assert.Nil(t, missing, "a pool outside the organization's list resolves to nil")

	agent, vcs := fixtureWorkspaces(t, org)
	p, err := agent.agentPool()
	require.NoError(t, err)
	require.NotNil(t, p)
	assert.Equal(t, "apool-yoGUFz5zcRMMz53i", p.Id.Data)
	p, err = vcs.agentPool()
	require.NoError(t, err)
	assert.Nil(t, p)
	assert.True(t, vcs.AgentPool.IsNull())

	assert.Equal(t, 1, fs.count("organizations/hashicorp/agent-pools"), "agent pools are listed once for every lookup")
}
