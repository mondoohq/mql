// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"fmt"
	"net/http"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// A team member's id is the user's, so the same person in two teams must not
// share a cache entry: the second team would report the first team's role.
func TestTeamMembersAreScopedToTheTeam(t *testing.T) {
	env := setupTestEnv(t)
	env.serveJSON("GET /teams", teamsJSON)
	env.serveJSON("GET /teams/team-1/members", teamMembersJSON("admin", true))
	env.serveJSON("GET /teams/team-2/members", teamMembersJSON("viewer", false))

	teams := env.root(t).GetTeams()
	require.NoError(t, teams.Error)
	require.Len(t, teams.Data, 2)

	acme := teams.Data[0].(*mqlHerokuTeam)
	assert.Equal(t, "enterprise", acme.Type.Data)
	assert.Equal(t, "admin", acme.Role.Data)
	assert.Equal(t, 25.0, acme.MembershipLimit.Data)
	assert.Equal(t, "acme-sso", acme.IdentityProvider.Data.(map[string]any)["name"])

	side := teams.Data[1].(*mqlHerokuTeam)
	assert.True(t, side.MembershipLimit.IsNull())
	assert.Nil(t, side.IdentityProvider.Data)

	m1 := acme.GetMembers()
	require.NoError(t, m1.Error)
	m2 := side.GetMembers()
	require.NoError(t, m2.Error)
	require.Len(t, m1.Data, 1)
	require.Len(t, m2.Data, 1)

	a := m1.Data[0].(*mqlHerokuTeamMember)
	b := m2.Data[0].(*mqlHerokuTeamMember)
	assert.NotEqual(t, a.MqlID(), b.MqlID())
	assert.Equal(t, "admin", a.Role.Data)
	assert.True(t, a.TwoFactorEnabled.Data)
	assert.Equal(t, "viewer", b.Role.Data)
	assert.False(t, b.TwoFactorEnabled.Data)
}

func TestTeamReferences(t *testing.T) {
	env := setupTestEnv(t)
	env.serveJSON("GET /teams", teamsJSON)
	env.serveJSON("GET /apps", appsJSON)
	env.serveJSON("GET /spaces", spacesJSON)
	// Synthetic: from https://devcenter.heroku.com/articles/platform-api-reference#enterprise-account-list
	env.serveJSON("GET /enterprise-accounts", `[{"id":"ea-1","created_at":"2012-01-01T12:00:00Z","name":"acme-enterprise",
	  "updated_at":"2012-01-01T12:00:00Z","permissions":["view"],"trial":false,"partner_benefits":false,
	  "identity_provider":{"id":"idp-1","name":"acme-sso","owner":{"id":"ea-1","name":"acme-enterprise","type":"enterprise-account"}}}]`)
	// Synthetic: from https://devcenter.heroku.com/articles/platform-api-reference#team-app-list-by-team
	// app-3 and app-4 are team apps the account has not joined, so /apps does
	// not list them. Reading app-4 itself is refused.
	env.serveJSON("GET /teams/team-1/apps", `[{"id":"app-1","name":"web"},
	 {"id":"app-3","name":"internal","internal_routing":true,"maintenance":false,"locked":true,"joined":false,
	  "region":{"id":"r","name":"us"},"stack":{"id":"stack-24","name":"heroku-24"},
	  "build_stack":{"id":"stack-24","name":"heroku-24"},"owner":{"email":"team@example.com","id":"team-1"},
	  "team":{"name":"acme"},"space":{"id":"space-1","name":"prod"},
	  "created_at":"2012-01-01T12:00:00Z","updated_at":"2012-01-01T12:00:00Z"},
	 {"id":"app-4","name":"locked","internal_routing":null,"owner":null,"team":{"name":"acme"},
	  "region":{"id":"r","name":"eu"},"created_at":"2012-01-01T12:00:00Z","updated_at":"2012-01-01T12:00:00Z"}]`)
	env.serveJSON("GET /apps/app-3", `{"acm":true,"id":"app-3","name":"internal","region":{"id":"r","name":"us"},
	  "generation":{"id":"gen-2","name":"fir"},"maintenance":false,
	  "created_at":"2012-01-01T12:00:00Z","updated_at":"2012-01-01T12:00:00Z"}`)
	env.serveError("GET /apps/app-4", 403, "forbidden")

	root := env.root(t)
	acme := root.GetTeams().Data[0].(*mqlHerokuTeam)

	ea := acme.GetEnterpriseAccount()
	require.NoError(t, ea.Error)
	assert.Same(t, root.GetEnterpriseAccounts().Data[0], ea.Data)
	assert.Equal(t, []any{"view"}, ea.Data.Permissions.Data)

	// ssoEnabled follows the identity provider; isDefault decodes `default`.
	assert.True(t, acme.SsoEnabled.Data)
	assert.True(t, acme.IsDefault.Data)
	assert.True(t, ea.Data.SsoEnabled.Data)

	side := root.GetTeams().Data[1].(*mqlHerokuTeam)
	assert.False(t, side.SsoEnabled.Data)
	assert.False(t, side.IsDefault.Data)
	sideEA := side.GetEnterpriseAccount()
	require.NoError(t, sideEA.Error)
	assert.True(t, sideEA.IsNull())

	// A refused app info does not fail the team's app list: the list is
	// built from the team app records.
	apps := acme.GetApps()
	require.NoError(t, apps.Error)
	require.Len(t, apps.Data, 3)
	assert.Same(t, root.GetApps().Data[0], apps.Data[0])

	internal := apps.Data[1].(*mqlHerokuApp)
	assert.Equal(t, "internal", internal.Name.Data)
	assert.True(t, internal.InternalRouting.Data)
	assert.Equal(t, "team@example.com", internal.OwnerEmail.Data)
	internalTeam := internal.GetTeam()
	require.NoError(t, internalTeam.Error)
	assert.Same(t, acme, internalTeam.Data)
	// acm and generation are not in the team app record; they come from the app info.
	assert.True(t, internal.GetAcmEnabled().Data)
	assert.Equal(t, "fir", internal.GetGeneration().Data)

	locked := apps.Data[2].(*mqlHerokuApp)
	assert.Equal(t, "locked", locked.Name.Data)
	assert.True(t, locked.InternalRouting.IsNull())
	assert.True(t, locked.OwnerEmail.IsNull())
	assert.Error(t, locked.GetAcmEnabled().Error)

	spaces := acme.GetSpaces()
	require.NoError(t, spaces.Error)
	require.Len(t, spaces.Data, 1)
	assert.Equal(t, "prod", spaces.Data[0].(*mqlHerokuSpace).Name.Data)
	assert.Empty(t, side.GetSpaces().Data)

	// A team outside the team list is read once; a 404 is remembered, so the
	// second lookup sends no request.
	calls := 0
	env.Mux.HandleFunc("GET /teams/team-9", func(w http.ResponseWriter, r *http.Request) {
		calls++
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusNotFound)
		fmt.Fprint(w, `{"id":"not_found","message":"Not found"}`)
	})
	_, err := teamRef(env.Runtime, "team-9")
	assert.ErrorContains(t, err, "not found")
	_, err = teamRef(env.Runtime, "team-9")
	assert.ErrorContains(t, err, "not found")
	assert.Equal(t, 1, calls)

	// The app's team resolves to the instance in the team list.
	webTeam := root.GetApps().Data[0].(*mqlHerokuApp).GetTeam()
	require.NoError(t, webTeam.Error)
	assert.Same(t, acme, webTeam.Data)
}

func TestEnterpriseAccountMembers(t *testing.T) {
	env := setupTestEnv(t)
	env.serveJSON("GET /enterprise-accounts", `[{"id":"ea-1","name":"acme-enterprise","permissions":["view","manage"],
	  "created_at":"2012-01-01T12:00:00Z","updated_at":"2012-01-01T12:00:00Z","identity_provider":null}]`)
	// Synthetic: from https://devcenter.heroku.com/articles/platform-api-reference#enterprise-account-member-list
	env.serveJSON("GET /enterprise-accounts/ea-1/members", `[
	 {"enterprise_account":{"id":"ea-1","name":"acme-enterprise"},"id":"m-1",
	  "permissions":[{"description":"View enterprise account members and teams.","name":"view"},{"description":"Manage.","name":"manage"}],
	  "user":{"email":"admin@example.com","id":"user-1"},"two_factor_authentication":false,
	  "identity_provider":{"id":"idp-1","name":"acme-sso","redacted":false,"owner":{"id":"ea-1","name":"acme-enterprise","type":"enterprise-account"}}},
	 {"enterprise_account":{"id":"ea-1","name":"acme-enterprise"},"id":"m-2","permissions":[{"description":"","name":"view"}],
	  "user":{"email":"viewer@example.com","id":"user-2"},"two_factor_authentication":true,"identity_provider":null}
	]`)

	ea := env.root(t).GetEnterpriseAccounts().Data[0].(*mqlHerokuEnterpriseAccount)
	members := ea.GetMembers()
	require.NoError(t, members.Error)
	require.Len(t, members.Data, 2)

	admin := members.Data[0].(*mqlHerokuEnterpriseAccountMember)
	assert.Equal(t, "admin@example.com", admin.Email.Data)
	assert.Equal(t, []any{"view", "manage"}, admin.Permissions.Data)
	assert.False(t, admin.TwoFactorEnabled.Data)
	assert.True(t, admin.Federated.Data)

	viewer := members.Data[1].(*mqlHerokuEnterpriseAccountMember)
	assert.True(t, viewer.TwoFactorEnabled.Data)
	assert.False(t, viewer.Federated.Data)
}
