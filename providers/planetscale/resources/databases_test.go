// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Fixtures: acmeAPI in organization_test.go, built from
// https://api.planetscale.com/v1/openapi-spec.

func testDatabases(t *testing.T, api *fakeAPI) (*mqlPlanetscaleDatabase, *mqlPlanetscaleDatabase) {
	t.Helper()
	org := testOrg(t, newTestRuntime(t, api))
	dbs := org.GetDatabases()
	require.NoError(t, dbs.Error)
	require.Len(t, dbs.Data, 2)
	return dbs.Data[0].(*mqlPlanetscaleDatabase), dbs.Data[1].(*mqlPlanetscaleDatabase)
}

func TestDatabaseFields(t *testing.T) {
	app, pg := testDatabases(t, acmeAPI())
	assert.Equal(t, "mysql", app.Kind.Data)
	assert.True(t, app.RequireApprovalForDeploy.Data)
	assert.False(t, pg.RequireApprovalForDeploy.Data)
	assert.True(t, app.AutomaticMigrations.IsNull(), "absent automatic_migrations stays null")
}

func TestDatabaseRegion(t *testing.T) {
	app, pg := testDatabases(t, acmeAPI())
	r := app.GetRegion()
	require.NoError(t, r.Error)
	require.NotNil(t, r.Data)
	assert.Equal(t, "us-east", r.Data.Slug.Data)
	assert.Equal(t, "single", r.Data.Tenancy.Data)

	r = pg.GetRegion()
	require.NoError(t, r.Error)
	assert.Nil(t, r.Data)
	assert.True(t, r.IsNull(), "a null region reads null")
}

func TestDatabaseDefaultBranch(t *testing.T) {
	api := acmeAPI()
	app, _ := testDatabases(t, api)
	b := app.GetDefaultBranch()
	require.NoError(t, b.Error)
	require.NotNil(t, b.Data)
	assert.Equal(t, "b1", b.Data.Id.Data)
	assert.True(t, b.Data.Production.Data)
	// Resolving the default branch and listing branches share one call.
	app.GetBranches()
	assert.Equal(t, 1, api.hitCount("/organizations/acme/databases/app/branches"))
}

func TestDatabaseIPRestrictionsOnlyForPostgreSQL(t *testing.T) {
	api := acmeAPI()
	app, pg := testDatabases(t, api)

	rules := app.GetIpRestrictions()
	require.NoError(t, rules.Error)
	assert.Empty(t, rules.Data)
	assert.Equal(t, 0, api.hitCount("/organizations/acme/databases/app/cidrs"), "a MySQL database is never asked for cidrs")

	rules = pg.GetIpRestrictions()
	require.NoError(t, rules.Error)
	require.Len(t, rules.Data, 1)
	rule := rules.Data[0].(*mqlPlanetscaleIpRestriction)
	assert.Equal(t, []any{"198.51.100.0/24"}, rule.Cidrs.Data)
	assert.True(t, rule.Description.IsNull())
}

func TestDatabaseBackupPolicies(t *testing.T) {
	app, _ := testDatabases(t, acmeAPI())
	policies := app.GetBackupPolicies()
	require.NoError(t, policies.Error)
	require.Len(t, policies.Data, 1)
	p := policies.Data[0].(*mqlPlanetscaleBackupPolicy)
	assert.Equal(t, "production", p.Target.Data)
	assert.True(t, p.Required.Data)
	assert.True(t, p.ScheduleDay.IsNull())
	assert.Same(t, app, p.Database.Data)
}

func TestDeployRequestQueries(t *testing.T) {
	// Synthetic: the filter format is the one documented for list_deploy_requests.
	now := time.Date(2026, 12, 18, 10, 30, 0, 0, time.FixedZone("CET", 3600))
	qs := deployRequestQueries(now)
	require.Len(t, qs, 2)
	assert.Equal(t, "open", qs[0].Get("state"))
	assert.Equal(t, "2026-09-19T09:30:00Z..2026-12-18T09:30:00Z", qs[1].Get("deployed_at"))
	assert.Empty(t, qs[1].Get("state"))
}

func TestDeployRequestBranches(t *testing.T) {
	api := acmeAPI()
	app, _ := testDatabases(t, api)
	reqs := app.GetDeployRequests()
	require.NoError(t, reqs.Error)
	// dr1 is in both lists and is read once.
	require.Len(t, reqs.Data, 3)
	ids := []string{}
	for _, r := range reqs.Data {
		ids = append(ids, r.(*mqlPlanetscaleDeployRequest).Id.Data)
	}
	assert.Equal(t, []string{"dr1", "dr3", "dr2"}, ids)
	assert.Len(t, api.queries["/organizations/acme/databases/app/deploy-requests"], 2, "open and recently deployed, no full history")

	open := reqs.Data[0].(*mqlPlanetscaleDeployRequest)
	assert.True(t, open.Approved.Data)
	b := open.GetBranch()
	require.NoError(t, b.Error)
	require.NotNil(t, b.Data)
	assert.Equal(t, "dev", b.Data.Name.Data)
	into := open.GetIntoBranch()
	require.NoError(t, into.Error)
	require.NotNil(t, into.Data)
	assert.Equal(t, "main", into.Data.Name.Data)

	// A branch name reused after the deploy request's branch was deleted
	// does not resolve to the new branch.
	reused := reqs.Data[1].(*mqlPlanetscaleDeployRequest)
	b = reused.GetBranch()
	require.NoError(t, b.Error)
	assert.Nil(t, b.Data)
	assert.True(t, b.IsNull())

	// A deploy request whose branch was deleted keeps the name, and its
	// branch reads null.
	closed := reqs.Data[2].(*mqlPlanetscaleDeployRequest)
	assert.Equal(t, "gone", closed.BranchName.Data)
	b = closed.GetBranch()
	require.NoError(t, b.Error)
	assert.Nil(t, b.Data)
	assert.True(t, b.IsNull())
	assert.False(t, closed.Approved.Data)
}
