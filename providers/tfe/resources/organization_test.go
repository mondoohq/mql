// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"errors"
	"net/http"
	"testing"
	"time"

	"github.com/hashicorp/go-tfe"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/llx"
)

func TestOrganizationFromFixture(t *testing.T) {
	org, _ := fixtureOrg(t, orgRoutes())

	assert.Equal(t, "hashicorp", org.Name.Data)
	assert.Equal(t, "org-Bzyc2JuegvVLAibn", org.ExternalId.Data)
	assert.Equal(t, "hashicorp@example.com", org.Email.Data)
	assert.Equal(t, "password", org.CollaboratorAuthPolicy.Data)
	assert.False(t, org.TwoFactorRequired.IsNull(), "a reported password policy is false, not null")
	assert.False(t, org.TwoFactorRequired.Data)
	assert.False(t, org.TwoFactorConformant.Data)
	assert.Equal(t, int64(0), org.SessionTimeoutMinutes.Data, "a null session-timeout means the instance default")
	assert.False(t, org.CostEstimationEnabled.Data)
	assert.False(t, org.AssessmentsEnforced.Data)
	assert.True(t, org.AggregatedCommitStatusEnabled.Data)
	assert.True(t, org.SpeculativePlanManagementEnabled.Data)
	assert.Equal(t, "remote", org.DefaultExecutionMode.Data)
	assert.True(t, org.UserTokensEnabled.Data)
	require.NotNil(t, org.CreatedAt.Data)
	assert.Equal(t, time.Date(2021, 8, 24, 23, 10, 4, 675000000, time.UTC), org.CreatedAt.Data.UTC())

	// The Show Organization sample carries no default-project relationship.
	p, err := org.defaultProject()
	require.NoError(t, err)
	assert.Nil(t, p)
	assert.True(t, org.DefaultProject.IsNull())
}

func TestTwoFactorRequired(t *testing.T) {
	// Synthetic: the collaborator-auth-policy values of the organizations documentation.
	required := twoFactorRequired(tfe.AuthPolicyTwoFactor)
	require.NotNil(t, required)
	assert.True(t, *required)

	password := twoFactorRequired(tfe.AuthPolicyPassword)
	require.NotNil(t, password)
	assert.False(t, *password)

	assert.Nil(t, twoFactorRequired(""), "an unreported policy is null, not false")
	assert.Nil(t, twoFactorRequired("sso_mandatory"), "an unknown policy is null, not false")
}

func TestOrganizationInitByName(t *testing.T) {
	// An unscoped connection resolves an organization by its name.
	runtime, _ := newFixtureRuntime(t, "", nil, orgRoutes())
	res, err := NewResource(runtime, "tfe.organization", map[string]*llx.RawData{"name": llx.StringData("hashicorp")})
	require.NoError(t, err)
	assert.Equal(t, "org-Bzyc2JuegvVLAibn", res.(*mqlTfeOrganization).ExternalId.Data)

	// Without a name and without a scoped connection there is nothing to read.
	_, err = NewResource(runtime, "tfe.organization", map[string]*llx.RawData{})
	assert.ErrorContains(t, err, "needs a name")
}

func TestOrganizationInitNotFound(t *testing.T) {
	// Synthetic: the API answers 404 for an organization the token cannot see.
	runtime, _ := newFixtureRuntime(t, "", nil, map[string]fixtureRoute{
		"organizations/missing": {status: http.StatusNotFound},
	})
	res, err := NewResource(runtime, "tfe.organization", map[string]*llx.RawData{"name": llx.StringData("missing")})
	assert.Error(t, err, "an unknown organization is an error, never a blank resource")
	assert.Nil(t, res)
}

func TestOrganizationUnauthorized(t *testing.T) {
	// Synthetic: a revoked token answers 401.
	runtime, _ := newFixtureRuntime(t, "", nil, map[string]fixtureRoute{
		"organizations/hashicorp": {status: http.StatusUnauthorized},
	})
	_, err := NewResource(runtime, "tfe.organization", map[string]*llx.RawData{"name": llx.StringData("hashicorp")})
	require.Error(t, err)
	assert.ErrorIs(t, err, llx.ErrUnauthenticated)
}

func TestOrganizationMembershipsFromFixture(t *testing.T) {
	org, fs := fixtureOrg(t, orgRoutes())

	members, err := org.memberships()
	require.NoError(t, err)
	require.Len(t, members, 3)

	admin := members[0].(*mqlTfeOrganizationMembership)
	assert.Equal(t, "ou-tTJph1AQVK5ZmdND", admin.Id.Data)
	assert.Equal(t, "active", admin.Status.Data)
	u, err := admin.user()
	require.NoError(t, err)
	require.NotNil(t, u)
	assert.Equal(t, "user-J8oxGmRk5eC2WLfX", u.Id.Data)
	assert.False(t, u.TwoFactorEnabled.IsNull())
	assert.False(t, u.TwoFactorEnabled.Data, "the included user has two-factor disabled")

	teams, err := admin.teams()
	require.NoError(t, err)
	require.Len(t, teams, 1, "a team the token cannot see is left out")
	assert.Equal(t, "team-6p5jTwJQXwqZBncC", teams[0].(*mqlTfeTeam).Id.Data)

	// A user the response did not include has no two-factor state: null, not false.
	member := members[1].(*mqlTfeOrganizationMembership)
	u, err = member.user()
	require.NoError(t, err)
	require.NotNil(t, u)
	assert.True(t, u.TwoFactorEnabled.IsNull())

	invited := members[2].(*mqlTfeOrganizationMembership)
	assert.Equal(t, "invited", invited.Status.Data)
	u, err = invited.user()
	require.NoError(t, err)
	assert.Nil(t, u)
	assert.True(t, invited.User.IsNull())

	assert.Contains(t, fs.query["organizations/hashicorp/organization-memberships"][0], "include=user")
}

func TestOrganizationListsFromFixture(t *testing.T) {
	org, _ := fixtureOrg(t, orgRoutes())

	projects, err := org.projects()
	require.NoError(t, err)
	require.Len(t, projects, 2)
	def := projects[0].(*mqlTfeProject)
	assert.Equal(t, "Default Project", def.Name.Data)
	assert.Equal(t, "remote", def.DefaultExecutionMode.Data)
	assert.True(t, def.AutoDestroyActivityDuration.IsNull(), "no auto-destroy is null")
	assert.Equal(t, "14d", projects[1].(*mqlTfeProject).AutoDestroyActivityDuration.Data)

	keys, err := org.sshKeys()
	require.NoError(t, err)
	require.Len(t, keys, 1)
	assert.Equal(t, "SSH Key", keys[0].(*mqlTfeSshKey).Name.Data)

	clients, err := org.oauthClients()
	require.NoError(t, err)
	require.Len(t, clients, 1)
	oc := clients[0].(*mqlTfeOauthClient)
	assert.Equal(t, "github", oc.ServiceProvider.Data)
	assert.Equal(t, "GitHub", oc.ServiceProviderDisplayName.Data)
	assert.True(t, oc.Name.IsNull(), "the documented name is null")
	assert.False(t, oc.OrganizationScoped.IsNull())
	assert.False(t, oc.OrganizationScoped.Data)
}

func TestOrganizationTokenFromFixture(t *testing.T) {
	org, _ := fixtureOrg(t, orgRoutes())
	tok, err := org.token()
	require.NoError(t, err)
	require.NotNil(t, tok)
	assert.Equal(t, "4111756", tok.Id.Data)
	assert.Equal(t, "", tok.Description.Data)
	assert.Nil(t, tok.LastUsedAt.Data)
	require.NotNil(t, tok.ExpiresAt.Data)
	assert.Equal(t, time.Date(2023, 4, 6, 12, 0, 0, 0, time.UTC), tok.ExpiresAt.Data.UTC())
	assert.NotContains(t, dumpResource(tok), "FIXTURE-TOKEN-VALUE")
}

func TestOrganizationTokenAbsent(t *testing.T) {
	// Synthetic: 404 for an organization without a token, read by a caller that
	// may manage the token (can-update-api-token in the fixture organization).
	routes := orgRoutes()
	routes["organizations/hashicorp/authentication-token"] = fixtureRoute{status: http.StatusNotFound}
	org, _ := fixtureOrg(t, routes)
	tok, err := org.token()
	require.NoError(t, err)
	assert.Nil(t, tok)
	assert.True(t, org.Token.IsNull())
}

func TestOrganizationTokenNotReadable(t *testing.T) {
	// Synthetic: the same 404 for a caller without can-update-api-token cannot
	// mean "no token", so it is an error.
	routes := orgRoutes()
	routes["organizations/hashicorp/authentication-token"] = fixtureRoute{status: http.StatusNotFound}
	org, _ := fixtureOrg(t, routes)
	org.canManageAPIToken = false
	tok, err := org.token()
	assert.Nil(t, tok)
	assert.ErrorContains(t, err, "cannot tell whether organization \"hashicorp\" has an API token")
	assert.True(t, errors.Is(err, llx.ErrForbidden), "a refusal is classified, not a plain error")
	assert.True(t, errors.Is(err, tfe.ErrResourceNotFound), "the SDK error stays wrapped")
}
