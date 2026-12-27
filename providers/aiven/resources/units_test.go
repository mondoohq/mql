// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Synthetic: from https://api.aiven.io/doc/#tag/Account/operation/AccountList.
// Organization org1 has a unit with a nested unit; org2 has its own.
const accountsJSON = `{"accounts":[
	{"account_id":"a1","account_name":"Acme","organization_id":"org1","parent_account_id":null},
	{"account_id":"a2","account_name":"Payments","organization_id":"org1","parent_account_id":"a1"},
	{"account_id":"a3","account_name":"Cards","organization_id":"org1","parent_account_id":"a2"},
	{"account_id":"b2","account_name":"Other","organization_id":"org2","parent_account_id":"b1"}]}`

func TestOrganizationUnits(t *testing.T) {
	routes := orgRoutes()
	routes["/v1/account"] = route{body: accountsJSON}
	routes["/v1/project"] = route{body: `{"projects":[
		{"project_name":"top","organization_id":"org1","account_id":"a1"},
		{"project_name":"pay","organization_id":"org1","account_id":"a2"}]}`}
	// Synthetic: from https://api.aiven.io/doc/#tag/Permissions/operation/PermissionsGet
	routes["/v1/organization/org1/permissions/organization_unit/a2"] = route{body: `{"permissions":[
		{"principal_id":"ug1","principal_type":"user_group","permissions":["admin"]}]}`}
	api, org := testOrganization(t, routes)

	units, err := org.units()
	require.NoError(t, err)
	require.Len(t, units, 2, "the root account and other organizations' units are not units of org1")
	payments, cards := units[0].(*mqlAivenOrganizationUnit), units[1].(*mqlAivenOrganizationUnit)
	assert.Equal(t, "Payments", payments.Name.Data)

	parent, err := cards.parent()
	require.NoError(t, err)
	assert.Same(t, payments, parent)
	parent, err = payments.parent()
	require.NoError(t, err)
	assert.Nil(t, parent, "directly under the organization")
	assert.True(t, payments.Parent.IsNull())
	o, err := cards.organization()
	require.NoError(t, err)
	assert.Same(t, org, o)

	projects, err := payments.projects()
	require.NoError(t, err)
	require.Len(t, projects, 1)
	pay := projects[0].(*mqlAivenProject)
	assert.Equal(t, "pay", pay.Name.Data)
	u, err := pay.unit()
	require.NoError(t, err)
	assert.Same(t, payments, u)
	top, err := projectByName(org.MqlRuntime, "top")
	require.NoError(t, err)
	u, err = top.unit()
	require.NoError(t, err)
	assert.Nil(t, u)
	assert.True(t, top.Unit.IsNull())

	perms, err := payments.permissions()
	require.NoError(t, err)
	require.Len(t, perms, 1)
	grant := perms[0].(*mqlAivenOrganizationPermission)
	assert.Equal(t, "organization_unit", grant.ResourceType.Data)
	u, err = grant.unit()
	require.NoError(t, err)
	assert.Same(t, payments, u)
	onOrg, err := grant.organization()
	require.NoError(t, err)
	assert.Nil(t, onOrg)

	assert.Equal(t, 1, api.hitCount("/v1/account"))
}
