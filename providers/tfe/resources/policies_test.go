// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"testing"

	"github.com/hashicorp/go-tfe"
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

func TestPolicyBlocking(t *testing.T) {
	// Synthetic: the enforcement levels of the policies documentation.
	for level, want := range map[tfe.EnforcementLevel]bool{
		tfe.EnforcementHard:      true,
		tfe.EnforcementMandatory: true,
		tfe.EnforcementSoft:      false,
		tfe.EnforcementAdvisory:  false,
	} {
		got := policyBlocking(level)
		require.NotNil(t, got, string(level))
		assert.Equal(t, want, *got, string(level))
	}
	assert.Nil(t, policyBlocking(""), "no level is null, not false")
	assert.Nil(t, policyBlocking("some-future-level"))
}

func TestPoliciesFromFixture(t *testing.T) {
	org, fs := fixtureOrg(t, orgRoutes())

	policies, err := org.policies()
	require.NoError(t, err)
	require.Len(t, policies, 2)
	sentinel := policies[0].(*mqlTfePolicy)
	assert.Equal(t, "my-example-policy", sentinel.Name.Data)
	assert.Equal(t, "sentinel", sentinel.Kind.Data)
	assert.Equal(t, "advisory", sentinel.EnforcementLevel.Data)
	assert.False(t, sentinel.Blocking.IsNull())
	assert.False(t, sentinel.Blocking.Data)
	assert.Equal(t, int64(0), sentinel.PolicySetCount.Data)
	opa := policies[1].(*mqlTfePolicy)
	assert.Equal(t, "opa", opa.Kind.Data)
	assert.Equal(t, "", opa.Description.Data)

	// The fixture policy set names the Sentinel policy.
	sets, err := sentinel.policySets()
	require.NoError(t, err)
	require.Len(t, sets, 1)
	assert.Equal(t, "polset-3yVQZvHzf5j3WRJ1", sets[0].(*mqlTfePolicySet).Id.Data)
	sets, err = opa.policySets()
	require.NoError(t, err)
	assert.Empty(t, sets, "the OPA policy's set is not in the organization's list")

	inSet, err := sets0(t, org).policies()
	require.NoError(t, err)
	require.Len(t, inSet, 1)
	assert.Equal(t, "pol-u3S5p2Uwk21keu1s", inSet[0].(*mqlTfePolicy).Id.Data)

	assert.Equal(t, 1, fs.count("organizations/hashicorp/policies"), "policies are listed once for every lookup")

	// Synthetic: a second construction of a cached policy returns the cached
	// resource and leaves its organization as it was.
	again, err := newMqlTfePolicy(org.MqlRuntime, "other-org", &tfe.Policy{ID: sentinel.Id.Data})
	require.NoError(t, err)
	assert.Same(t, sentinel, again)
	assert.Equal(t, "hashicorp", again.orgName)
	assert.Equal(t, "my-example-policy", again.Name.Data)

	// Synthetic: the same holds for a policy set and a variable set, whose
	// cached relation lists a second, sparser construction must not clear.
	set := sets0(t, org)
	setAgain, err := newMqlTfePolicySet(org.MqlRuntime, "other-org", &tfe.PolicySet{ID: set.Id.Data})
	require.NoError(t, err)
	assert.Same(t, set, setAgain)
	assert.Equal(t, []string{"pol-u3S5p2Uwk21keu1s"}, setAgain.cachePolicyIDs)

	vs, err := newMqlTfeVariableSet(org.MqlRuntime, "hashicorp", &tfe.VariableSet{ID: "varset-synthetic1", Workspaces: []*tfe.Workspace{{ID: "ws-1"}}})
	require.NoError(t, err)
	vsAgain, err := newMqlTfeVariableSet(org.MqlRuntime, "other-org", &tfe.VariableSet{ID: "varset-synthetic1"})
	require.NoError(t, err)
	assert.Same(t, vs, vsAgain)
	assert.Equal(t, []string{"ws-1"}, vsAgain.cacheWorkspaceIDs)
	assert.Equal(t, "hashicorp", vsAgain.orgName)
}

func sets0(t *testing.T, org *mqlTfeOrganization) *mqlTfePolicySet {
	t.Helper()
	sets, err := org.policySets()
	require.NoError(t, err)
	require.NotEmpty(t, sets)
	return sets[0].(*mqlTfePolicySet)
}
