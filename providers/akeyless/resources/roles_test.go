// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/providers/akeyless/connection"
)

func TestAccessLevel(t *testing.T) {
	// Synthetic: the paths the Terraform provider writes for all and own.
	assert.Equal(t, "all", accessLevel("/*"))
	assert.Equal(t, "own", accessLevel("/self"))
	assert.Equal(t, "none", accessLevel(""))
	// Synthetic: any other path grants part of the account, never none.
	assert.Equal(t, "scoped", accessLevel("/other"))
}

func TestSplitRoleRules(t *testing.T) {
	// Synthetic: one path rule and two access rules.
	rules, levels, other := splitRoleRules([]connection.PathRule{
		{Type: "item-rule", Path: "/a/*", Capabilities: []string{"read"}},
		{Type: "search-rule", Path: "/*"},
		{Type: "event-forwarder-rule", Path: "/self"},
	})
	require.Len(t, rules, 1)
	assert.Equal(t, "item-rule", rules[0].Type)
	assert.Equal(t, "all", levels["auditAccess"])
	assert.Equal(t, "own", levels["eventForwardersAccess"])
	assert.Equal(t, "none", levels["analyticsAccess"])
	assert.Len(t, levels, len(accessRuleFields))
	assert.Empty(t, other)

	// Synthetic: a role without rules has no path rules and no access.
	rules, levels, other = splitRoleRules(nil)
	assert.Empty(t, rules)
	assert.Empty(t, other)
	for field, level := range levels {
		assert.Equal(t, "none", level, field)
	}
}

func TestSplitRoleRulesWidestLevelWins(t *testing.T) {
	// Synthetic: two rules of one access type, in either order, report the
	// wider level.
	for _, order := range [][]string{{"/self", "/*"}, {"/*", "/self"}} {
		_, levels, _ := splitRoleRules([]connection.PathRule{
			{Type: "search-rule", Path: order[0]},
			{Type: "search-rule", Path: order[1]},
		})
		assert.Equal(t, "all", levels["auditAccess"], order)
	}
	_, levels, _ := splitRoleRules([]connection.PathRule{
		{Type: "gw-reports-rule", Path: "/gw/a"},
		{Type: "gw-reports-rule", Path: "/self"},
	})
	assert.Equal(t, "scoped", levels["gwAnalyticsAccess"])
}

func TestSplitRoleRulesOtherTypes(t *testing.T) {
	// Synthetic: ara-rule is a path rule and ara-reports-rule and
	// reverse-rbac-rule are access rules (akeyless-go v5 SetRoleRule,
	// DeleteRoleRule); "some-new-rule" stands for a type this provider does
	// not know, which must not read as a path rule.
	rules, levels, other := splitRoleRules([]connection.PathRule{
		{Type: "ara-rule", Path: "/agents/*", Capabilities: []string{"read"}},
		{Type: "ara-reports-rule", Path: "/*"},
		{Type: "reverse-rbac-rule", Path: "/self"},
		{Type: "some-new-rule", Path: "/*"},
		{Type: "some-new-rule", Path: "/x"},
	})
	require.Len(t, rules, 1)
	assert.Equal(t, "ara-rule", rules[0].Type)
	assert.Equal(t, "all", levels["araReportsAccess"])
	assert.Equal(t, "own", levels["reverseRbacAccess"])
	assert.Equal(t, map[string][]string{"some-new-rule": {"/*", "/x"}}, other)
}

func TestRoles(t *testing.T) {
	// Synthetic: fixtures in fakeAPI, from the Role model docs.
	root := newRoot(t, newTestRuntime(t, nil))
	list := root.GetRoles()
	require.NoError(t, list.Error)
	require.Len(t, list.Data, 1)
	role := list.Data[0].(*mqlAkeylessRole)

	assert.Equal(t, int64(2001), role.Id.Data)
	assert.Equal(t, "/deployers", role.Name.Data)
	assert.Equal(t, "CI deploy access", role.Description.Data)
	assert.False(t, role.DeleteProtection.Data)
	assert.Equal(t, "own", role.AuditAccess.Data)
	assert.Equal(t, "all", role.AnalyticsAccess.Data)
	assert.Equal(t, "none", role.SraReportsAccess.Data)
	assert.True(t, role.Admin.Data)
	assert.Equal(t, map[string]any{"some-new-rule": []any{"/*"}}, role.OtherRules.Data)

	rules := role.GetRules()
	require.NoError(t, rules.Error)
	require.Len(t, rules.Data, 2, "access rules are not path rules")
	read := rules.Data[0].(*mqlAkeylessRoleRule)
	assert.Equal(t, "/prod/*", read.Path.Data)
	assert.Equal(t, []any{"read", "list"}, read.Capabilities.Data)
	assert.False(t, read.IsDeny.Data)
	deny := rules.Data[1].(*mqlAkeylessRoleRule)
	assert.True(t, deny.IsDeny.Data)

	assocs := role.GetAuthMethodAssociations()
	require.NoError(t, assocs.Error)
	require.Len(t, assocs.Data, 1)
	ra := assocs.Data[0].(*mqlAkeylessRoleAssociation)
	am := ra.GetAuthMethod()
	require.NoError(t, am.Error)
	require.NotNil(t, am.Data)
	assert.Equal(t, "/ci/github-oidc", am.Data.Name.Data)
}

func TestRoleAssociationDanglingReference(t *testing.T) {
	// Synthetic: an association naming an auth method the account no longer
	// lists resolves to null, not to an error.
	root := newRoot(t, newTestRuntime(t, map[string]string{
		"list-auth-methods": `{"auth_methods": []}`,
	}))
	roles := root.GetRoles()
	require.NoError(t, roles.Error)
	assocs := roles.Data[0].(*mqlAkeylessRole).GetAuthMethodAssociations()
	require.NoError(t, assocs.Error)
	am := assocs.Data[0].(*mqlAkeylessRoleAssociation).GetAuthMethod()
	require.NoError(t, am.Error)
	assert.Nil(t, am.Data)
}

func TestRoleAuthMethods(t *testing.T) {
	// Synthetic: the role names one auth method twice (two associations
	// with different sub-claims) and one the account does not list.
	root := newRoot(t, newTestRuntime(t, map[string]string{
		"list-roles": `{"roles": [{"role_name": "/deployers", "role_auth_methods_assoc": [
		  {"assoc_id": "ras-1", "auth_method_access_id": "p-oidc0001", "auth_method_sub_claims": {"repository": ["acme/app"]}},
		  {"assoc_id": "ras-2", "auth_method_access_id": "p-oidc0001", "auth_method_sub_claims": {"repository": ["acme/web"]}},
		  {"assoc_id": "ras-3", "auth_method_access_id": "p-gone0003"}
		]}]}`,
	}))
	roles := root.GetRoles()
	require.NoError(t, roles.Error)
	ams := roles.Data[0].(*mqlAkeylessRole).GetAuthMethods()
	require.NoError(t, ams.Error)
	require.Len(t, ams.Data, 1)
	assert.Equal(t, "p-oidc0001", ams.Data[0].(*mqlAkeylessAuthMethod).AccessId.Data)
}
