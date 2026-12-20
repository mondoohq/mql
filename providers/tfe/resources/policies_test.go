// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestPolicySetsFromFixture(t *testing.T) {
	org, fs := fixtureOrg(t, orgRoutes())

	sets, err := org.policySets()
	require.NoError(t, err)
	require.Len(t, sets, 1)
	ps := sets[0].(*mqlTfePolicySet)
	assert.Equal(t, "production", ps.Name.Data)
	assert.Equal(t, "sentinel", ps.Kind.Data)
	assert.False(t, ps.Global.Data)
	assert.True(t, ps.Overridable.Data)
	assert.True(t, ps.AgentEnabled.Data)
	assert.Equal(t, "0.23.0", ps.PolicyToolVersion.Data)
	assert.Equal(t, int64(1), ps.WorkspaceCount.Data)
	repo := ps.VcsRepo.Data.(map[string]any)
	assert.Equal(t, "hashicorp/my-policy-sets", repo["identifier"])
	assert.NotContains(t, repo, "tagsRegex")

	ws, err := ps.workspaces()
	require.NoError(t, err)
	require.Len(t, ws, 1)
	assert.Equal(t, "ws-2HRvNs49EWPjDqT1", ws[0].(*mqlTfeWorkspace).Id.Data)
	excluded, err := ps.excludedWorkspaces()
	require.NoError(t, err)
	assert.Empty(t, excluded, "the excluded workspace is not in the organization's list")

	assert.Contains(t, fs.query["organizations/hashicorp/policy-sets"][0], "include=workspaces%2Cprojects%2Cworkspace_exclusions")

	// The set enforces on the workspace it is attached to, and not on the other.
	agent, vcs := fixtureWorkspaces(t, org)
	got, err := vcs.policySets()
	require.NoError(t, err)
	require.Len(t, got, 1)
	assert.Equal(t, "polset-3yVQZvHzf5j3WRJ1", got[0].(*mqlTfePolicySet).Id.Data)
	got, err = agent.policySets()
	require.NoError(t, err)
	assert.Empty(t, got)
}
