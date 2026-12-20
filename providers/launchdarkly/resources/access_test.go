// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"testing"
	"time"

	ldapi "github.com/launchdarkly/api-client-go/v27"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
)

func memberWithID(t *testing.T, members []any, id string) *mqlLaunchdarklyMember {
	t.Helper()
	for _, m := range members {
		if member := m.(*mqlLaunchdarklyMember); member.Id.Data == id {
			return member
		}
	}
	t.Fatalf("member %s not listed", id)
	return nil
}

func roleKeys(t *testing.T, v *plugin.TValue[[]any]) []string {
	t.Helper()
	require.NoError(t, v.Error)
	keys := []string{}
	for _, r := range v.Data {
		keys = append(keys, r.(*mqlLaunchdarklyCustomRole).Key.Data)
	}
	return keys
}

func TestMembers(t *testing.T) {
	acc := testAccount(t, testRuntime(t))
	members := acc.GetMembers()
	require.NoError(t, members.Error)
	require.Len(t, members.Data, 2)

	admin := memberWithID(t, members.Data, "m-admin")
	assert.Equal(t, "ada@example.com", admin.Email.Data)
	assert.Equal(t, "admin", admin.Role.Data)
	assert.True(t, admin.MfaEnabled.Data)
	assert.True(t, admin.MfaEnforced.Data)
	assert.Equal(t, map[string]any{"projects": []any{"default"}}, admin.RoleAttributes.Data)
	require.NotNil(t, admin.LastSeenAt.Data)
	assert.Equal(t, time.UnixMilli(1700000000000).UTC(), *admin.LastSeenAt.Data)
	// customRoles names one role by ID and one by key.
	assert.Equal(t, []string{"readers-plus", "release-managers"}, roleKeys(t, admin.GetCustomRoles()))
	teams := admin.GetTeams()
	require.NoError(t, teams.Error)
	require.Len(t, teams.Data, 1)
	assert.Equal(t, "platform", teams.Data[0].(*mqlLaunchdarklyTeam).Key.Data)

	invited := memberWithID(t, members.Data, "m-new")
	assert.False(t, invited.MfaEnabled.Data)
	assert.True(t, invited.PendingInvite.Data)
	// A member never seen has a null lastSeen, not the Unix epoch.
	assert.Nil(t, invited.LastSeenAt.Data)
	// An absent mfaEnforced and hasPassword stay null.
	assert.True(t, invited.MfaEnforced.IsNull())
	assert.True(t, invited.HasPassword.IsNull())
	assert.Empty(t, roleKeys(t, invited.GetCustomRoles()))
}

func TestTeams(t *testing.T) {
	// Synthetic: fixtures list m-admin in platform and m-new in ops.
	acc := testAccount(t, testRuntime(t))
	teams := acc.GetTeams()
	require.NoError(t, teams.Error)
	require.Len(t, teams.Data, 2)
	team := teams.Data[0].(*mqlLaunchdarklyTeam)
	assert.Equal(t, "Platform team", team.Description.Data)
	assert.True(t, team.IdpSynced.Data)

	// Members come from the account's member listing.
	members := team.GetMembers()
	require.NoError(t, members.Error)
	require.Len(t, members.Data, 1)
	assert.Equal(t, "m-admin", members.Data[0].(*mqlLaunchdarklyMember).Id.Data)

	// The expanded maintainers and roles are complete: no per-team call (the
	// fake API has no fixture for one).
	maintainers := team.GetMaintainers()
	require.NoError(t, maintainers.Error)
	require.Len(t, maintainers.Data, 1)
	// The maintainer resolves to the full member, not the summary.
	assert.True(t, maintainers.Data[0].(*mqlLaunchdarklyMember).MfaEnabled.Data)
	assert.Equal(t, []string{"release-managers"}, roleKeys(t, team.GetCustomRoles()))

	// The ops team answered one of its two roles and no maintainers, so both
	// are listed again.
	ops := teams.Data[1].(*mqlLaunchdarklyTeam)
	assert.Equal(t, []string{"readers-plus", "release-managers"}, roleKeys(t, ops.GetCustomRoles()))
	opsMaintainers := ops.GetMaintainers()
	require.NoError(t, opsMaintainers.Error)
	require.Len(t, opsMaintainers.Data, 1)
	assert.Equal(t, "m-new", opsMaintainers.Data[0].(*mqlLaunchdarklyMember).Id.Data)
	opsMembers := ops.GetMembers()
	require.NoError(t, opsMembers.Error)
	require.Len(t, opsMembers.Data, 1)
	assert.Equal(t, "m-new", opsMembers.Data[0].(*mqlLaunchdarklyMember).Id.Data)
}

func TestTeamExpansionCompleteness(t *testing.T) {
	// Synthetic: expanded team roles and maintainers; no target showed these.
	n := func(v int32) *int32 { return &v }
	keys, complete := teamRoleKeys(nil)
	assert.Nil(t, keys)
	assert.False(t, complete, "a team answered without expanded roles is incomplete")

	keys, complete = teamRoleKeys(&ldapi.TeamCustomRoles{TotalCount: n(1), Items: []ldapi.TeamCustomRole{{Key: ldapi.PtrString("a")}}})
	assert.Equal(t, []string{"a"}, keys)
	assert.True(t, complete)

	_, complete = teamRoleKeys(&ldapi.TeamCustomRoles{TotalCount: n(3), Items: []ldapi.TeamCustomRole{{Key: ldapi.PtrString("a")}}})
	assert.False(t, complete, "a total above the answered items is incomplete")

	_, complete = teamRoleKeys(&ldapi.TeamCustomRoles{Items: []ldapi.TeamCustomRole{}})
	assert.False(t, complete, "an expansion without a total is incomplete")

	keys, complete = teamRoleKeys(&ldapi.TeamCustomRoles{TotalCount: n(0)})
	assert.Empty(t, keys)
	assert.True(t, complete, "a team with no roles is complete")

	ids, complete := teamMaintainerIds(&ldapi.TeamMaintainers{TotalCount: n(1), Items: []ldapi.MemberSummary{{Id: "m-1"}}})
	assert.Equal(t, []string{"m-1"}, ids)
	assert.True(t, complete)
	_, complete = teamMaintainerIds(&ldapi.TeamMaintainers{TotalCount: n(2), Items: []ldapi.MemberSummary{{Id: "m-1"}}})
	assert.False(t, complete)
	_, complete = teamMaintainerIds(nil)
	assert.False(t, complete)
}

func TestCustomRoles(t *testing.T) {
	acc := testAccount(t, testRuntime(t))
	roles := acc.GetCustomRoles()
	require.NoError(t, roles.Error)
	require.Len(t, roles.Data, 2)
	rm := roles.Data[1].(*mqlLaunchdarklyCustomRole)
	assert.Equal(t, "no_access", rm.BasePermissions.Data)
	require.Len(t, rm.PolicyStatements.Data, 1)
	stmt := rm.PolicyStatements.Data[0].(map[string]any)
	assert.Equal(t, "deny", stmt["effect"])
	assert.Equal(t, []any{"viewProject"}, stmt["notActions"])
	// An absent description is null.
	assert.True(t, rm.Description.IsNull())
}

func TestAccessTokens(t *testing.T) {
	acc := testAccount(t, testRuntime(t))
	tokens := acc.GetAccessTokens()
	require.NoError(t, tokens.Error)
	require.Len(t, tokens.Data, 2)

	admin := tokens.Data[0].(*mqlLaunchdarklyAccessToken)
	assert.Equal(t, "admin", admin.Role.Data)
	assert.True(t, admin.ServiceToken.Data)
	assert.Equal(t, int64(20240415), admin.DefaultApiVersion.Data)
	// Never used and never expiring are null.
	assert.Nil(t, admin.LastUsedAt.Data)
	assert.Nil(t, admin.ExpiresAt.Data)
	owner := admin.GetOwner()
	require.NoError(t, owner.Error)
	assert.Equal(t, "m-admin", owner.Data.Id.Data)

	inline := tokens.Data[1].(*mqlLaunchdarklyAccessToken)
	assert.True(t, inline.Role.IsNull())
	require.NotNil(t, inline.LastUsedAt.Data)
	assert.Equal(t, time.UnixMilli(1700000000000).UTC(), *inline.LastUsedAt.Data)
	require.NotNil(t, inline.ExpiresAt.Data)
	assert.Equal(t, time.UnixMilli(1800000000000).UTC(), *inline.ExpiresAt.Data)
	require.Len(t, inline.InlineRoles.Data, 1)
	assert.Equal(t, []any{"updateOn"}, inline.InlineRoles.Data[0].(map[string]any)["actions"])
	assert.Equal(t, []string{"release-managers"}, roleKeys(t, inline.GetCustomRoles()))
	// The owner is no longer a member of the account.
	gone := inline.GetOwner()
	require.NoError(t, gone.Error)
	assert.Nil(t, gone.Data)
}

func TestMfaEnabled(t *testing.T) {
	assert.True(t, mfaEnabled("enabled"))
	assert.True(t, mfaEnabled(" Enabled "))
	assert.False(t, mfaEnabled("disabled"))
	assert.False(t, mfaEnabled("reset"))
	assert.False(t, mfaEnabled(""))
}

func TestCustomRolesByRef(t *testing.T) {
	runtime := testRuntime(t)
	keys := func(roles []any, err error) []string {
		t.Helper()
		require.NoError(t, err)
		res := []string{}
		for _, r := range roles {
			res = append(res, r.(*mqlLaunchdarklyCustomRole).Key.Data)
		}
		return res
	}
	// Synthetic: role-id-1 is readers-plus, role-id-2 is release-managers.
	assert.Equal(t, []string{"release-managers", "readers-plus"}, keys(customRolesByRef(runtime, []string{"release-managers", "role-id-1"})))
	// One role named by both its ID and its key is listed once.
	assert.Equal(t, []string{"readers-plus"}, keys(customRolesByRef(runtime, []string{"readers-plus", "role-id-1"})))
	// A reference the account does not list is left out.
	assert.Equal(t, []string{}, keys(customRolesByRef(runtime, []string{"gone"})))
}

func TestCustomRoleReverseEdges(t *testing.T) {
	// Synthetic: fixtures assign readers-plus to m-admin by ID and to the ops
	// team, release-managers to m-admin by key, to the platform and ops teams
	// and to tok-inline.
	runtime := testRuntime(t)
	readers, err := customRoleByRef(runtime, "readers-plus")
	require.NoError(t, err)
	rm, err := customRoleByRef(runtime, "release-managers")
	require.NoError(t, err)

	ids := func(v *plugin.TValue[[]any], id func(any) string) []string {
		t.Helper()
		require.NoError(t, v.Error)
		res := []string{}
		for _, x := range v.Data {
			res = append(res, id(x))
		}
		return res
	}
	memberID := func(x any) string { return x.(*mqlLaunchdarklyMember).Id.Data }
	teamKey := func(x any) string { return x.(*mqlLaunchdarklyTeam).Key.Data }
	tokenID := func(x any) string { return x.(*mqlLaunchdarklyAccessToken).Id.Data }

	assert.Equal(t, []string{"m-admin"}, ids(readers.GetMembers(), memberID))
	assert.Equal(t, []string{"ops"}, ids(readers.GetTeams(), teamKey))
	assert.Equal(t, []string{}, ids(readers.GetAccessTokens(), tokenID))

	assert.Equal(t, []string{"m-admin"}, ids(rm.GetMembers(), memberID))
	assert.Equal(t, []string{"platform", "ops"}, ids(rm.GetTeams(), teamKey))
	assert.Equal(t, []string{"tok-inline"}, ids(rm.GetAccessTokens(), tokenID))
}

func TestInitsResolveThroughListings(t *testing.T) {
	// Synthetic: keys and IDs from the fixtures.
	runtime := testRuntime(t)
	str := llx.StringData

	m, err := NewResource(runtime, "launchdarkly.member", map[string]*llx.RawData{"email": str("ADA@example.com")})
	require.NoError(t, err)
	assert.Equal(t, "m-admin", m.(*mqlLaunchdarklyMember).Id.Data)
	m, err = NewResource(runtime, "launchdarkly.member", map[string]*llx.RawData{"id": str("m-new")})
	require.NoError(t, err)
	assert.Equal(t, "new@example.com", m.(*mqlLaunchdarklyMember).Email.Data)

	team, err := NewResource(runtime, "launchdarkly.team", map[string]*llx.RawData{"key": str("platform")})
	require.NoError(t, err)
	assert.Equal(t, "Platform team", team.(*mqlLaunchdarklyTeam).Description.Data)

	role, err := NewResource(runtime, "launchdarkly.customRole", map[string]*llx.RawData{"id": str("role-id-2")})
	require.NoError(t, err)
	assert.Equal(t, "release-managers", role.(*mqlLaunchdarklyCustomRole).Key.Data)
	role, err = NewResource(runtime, "launchdarkly.customRole", map[string]*llx.RawData{"key": str("readers-plus")})
	require.NoError(t, err)
	assert.Equal(t, "role-id-1", role.(*mqlLaunchdarklyCustomRole).Id.Data)

	token, err := NewResource(runtime, "launchdarkly.accessToken", map[string]*llx.RawData{"id": str("tok-admin")})
	require.NoError(t, err)
	assert.Equal(t, "ci", token.(*mqlLaunchdarklyAccessToken).Name.Data)

	project, err := NewResource(runtime, "launchdarkly.project", map[string]*llx.RawData{"key": str("default")})
	require.NoError(t, err)
	assert.Equal(t, "proj-1", project.(*mqlLaunchdarklyProject).Id.Data)

	hook, err := NewResource(runtime, "launchdarkly.webhook", map[string]*llx.RawData{"id": str("wh-plain")})
	require.NoError(t, err)
	assert.Equal(t, "plain.example.com", hook.(*mqlLaunchdarklyWebhook).UrlHost.Data)

	relay, err := NewResource(runtime, "launchdarkly.relayProxyConfiguration", map[string]*llx.RawData{"id": str("relay-1")})
	require.NoError(t, err)
	assert.Equal(t, "edge", relay.(*mqlLaunchdarklyRelayProxyConfiguration).Name.Data)
}

func TestInitsFailOnAMiss(t *testing.T) {
	// Synthetic: none of these exist in the fixtures.
	runtime := testRuntime(t)
	cases := []struct {
		resource string
		args     map[string]*llx.RawData
		want     string
	}{
		{"launchdarkly.member", map[string]*llx.RawData{"email": llx.StringData("nobody@example.com")}, `launchdarkly.member with email "nobody@example.com" not found`},
		{"launchdarkly.member", map[string]*llx.RawData{}, "launchdarkly.member requires an id or an email"},
		{"launchdarkly.team", map[string]*llx.RawData{"key": llx.StringData("gone")}, `launchdarkly.team with key "gone" not found`},
		{"launchdarkly.customRole", map[string]*llx.RawData{"key": llx.StringData("gone")}, `launchdarkly.customRole with key "gone" not found`},
		{"launchdarkly.accessToken", map[string]*llx.RawData{"id": llx.StringData("gone")}, `launchdarkly.accessToken with id "gone" not found`},
		{"launchdarkly.project", map[string]*llx.RawData{"key": llx.StringData("gone")}, `launchdarkly.project with key "gone" not found`},
		{"launchdarkly.webhook", map[string]*llx.RawData{"id": llx.StringData("gone")}, `launchdarkly.webhook with id "gone" not found`},
		{"launchdarkly.relayProxyConfiguration", map[string]*llx.RawData{"id": llx.StringData("gone")}, `launchdarkly.relayProxyConfiguration with id "gone" not found`},
	}
	for _, c := range cases {
		t.Run(c.want, func(t *testing.T) {
			_, err := NewResource(runtime, c.resource, c.args)
			assert.EqualError(t, err, c.want)
		})
	}
}
