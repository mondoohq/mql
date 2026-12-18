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

func branchesByName(t *testing.T, db *mqlPlanetscaleDatabase) map[string]*mqlPlanetscaleBranch {
	t.Helper()
	branches := db.GetBranches()
	require.NoError(t, branches.Error)
	out := map[string]*mqlPlanetscaleBranch{}
	for _, b := range branches.Data {
		br := b.(*mqlPlanetscaleBranch)
		out[br.Name.Data] = br
	}
	return out
}

func TestBranchParentBranch(t *testing.T) {
	app, _ := testDatabases(t, acmeAPI())
	branches := branchesByName(t, app)

	parent := branches["dev"].GetParentBranch()
	require.NoError(t, parent.Error)
	require.NotNil(t, parent.Data)
	assert.Equal(t, "b1", parent.Data.Id.Data)

	// No parent, and a parent that no longer exists, both read null.
	for _, name := range []string{"main", "orphan"} {
		parent = branches[name].GetParentBranch()
		require.NoError(t, parent.Error)
		assert.Nil(t, parent.Data, name)
		assert.True(t, parent.IsNull(), name)
	}
}

func TestBranchSameNameInTwoDatabasesStaysDistinct(t *testing.T) {
	// Both databases have a branch named main; the cache must not merge them.
	app, pg := testDatabases(t, acmeAPI())
	appMain := branchesByName(t, app)["main"]
	pgMain := branchesByName(t, pg)["main"]
	assert.NotEqual(t, appMain.MqlID(), pgMain.MqlID())
	assert.True(t, appMain.SafeMigrations.Data)
	assert.False(t, pgMain.SafeMigrations.Data)
}

func TestBranchPasswords(t *testing.T) {
	api := acmeAPI()
	app, pg := testDatabases(t, api)

	pws := branchesByName(t, app)["main"].GetPasswords()
	require.NoError(t, pws.Error)
	require.Len(t, pws.Data, 2)
	admin := pws.Data[0].(*mqlPlanetscaleBranchPassword)
	assert.Equal(t, "admin", admin.Role.Data)
	assert.True(t, admin.ExpiresAt.IsNull(), "a password without expiry reads null")
	assert.Equal(t, []any{"10.0.0.0/8"}, admin.Cidrs.Data)
	assert.Equal(t, "main", admin.Branch.Data.Name.Data)
	region := admin.GetRegion()
	require.NoError(t, region.Error)
	require.NotNil(t, region.Data)
	assert.Equal(t, "us-east", region.Data.Slug.Data)

	reader := pws.Data[1].(*mqlPlanetscaleBranchPassword)
	assert.Empty(t, reader.Cidrs.Data, "null cidrs read as an empty list")
	assert.Equal(t, int64(86400), reader.TtlSeconds.Data)

	// The creator resolves to the member whose user ID is the actor's ID;
	// a creator who left the organization keeps a name and reads null.
	assert.Equal(t, "Admin", admin.CreatedByName.Data)
	creator := admin.GetCreatedBy()
	require.NoError(t, creator.Error)
	require.NotNil(t, creator.Data)
	assert.Equal(t, "m1", creator.Data.Id.Data)
	assert.Equal(t, "Former Member", reader.CreatedByName.Data)
	creator = reader.GetCreatedBy()
	require.NoError(t, creator.Error)
	assert.Nil(t, creator.Data)
	assert.True(t, creator.IsNull())
	assert.Equal(t, 1, api.hitCount("/organizations/acme/members"), "creators resolve through one member listing")

	// A PostgreSQL branch has no passwords and is never asked for them.
	pws = branchesByName(t, pg)["main"].GetPasswords()
	require.NoError(t, pws.Error)
	assert.Empty(t, pws.Data)
	assert.Equal(t, 0, api.hitCount("/organizations/acme/databases/pg/branches/main/passwords"))
}

func TestBranchRoles(t *testing.T) {
	api := acmeAPI()
	app, pg := testDatabases(t, api)

	roles := branchesByName(t, pg)["main"].GetRoles()
	require.NoError(t, roles.Error)
	require.Len(t, roles.Data, 1)
	role := roles.Data[0].(*mqlPlanetscaleBranchRole)
	assert.Equal(t, []any{"pg_read_all_data"}, role.InheritedRoles.Data)
	assert.True(t, role.TtlSeconds.IsNull())
	assert.True(t, role.IsDefault.Data)
	creator := role.GetCreatedBy()
	require.NoError(t, creator.Error)
	require.NotNil(t, creator.Data)
	assert.Equal(t, "dev@example.com", creator.Data.Email.Data)

	// A MySQL branch has no roles and is never asked for them.
	roles = branchesByName(t, app)["main"].GetRoles()
	require.NoError(t, roles.Error)
	assert.Empty(t, roles.Data)
	assert.Equal(t, 0, api.hitCount("/organizations/acme/databases/app/branches/main/roles"))
}
