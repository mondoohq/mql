// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"testing"

	"github.com/ctreminiom/go-atlassian/v2/pkg/infra/models"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/types"
)

func newTestRuntime() *plugin.Runtime {
	return plugin.NewRuntime(nil, nil, false, CreateResource, NewResource, GetData, SetData, nil)
}

// Synthetic: role actors as roles() stores them; no live site was read.
var testRoleActors = []any{
	map[string]any{"type": "atlassian-user-role-actor", "displayName": "Jane", "accountId": "a1"},
	map[string]any{"type": "atlassian-user-role-actor", "displayName": "Jane", "accountId": "a1"},
	map[string]any{"type": "atlassian-user-role-actor", "displayName": "Gone", "accountId": "a9"},
	map[string]any{"type": "atlassian-user-role-actor", "displayName": "No account"},
	map[string]any{"type": "atlassian-group-role-actor", "name": "admins", "displayName": "Admins"},
	map[string]any{"type": "atlassian-group-role-actor", "name": "", "displayName": "unlisted"},
}

func testProjectRole(t *testing.T, runtime *plugin.Runtime, id string, actors []any) *mqlAtlassianJiraProjectRole {
	t.Helper()
	res, err := CreateResource(runtime, "atlassian.jira.project.role", map[string]*llx.RawData{
		"id": llx.StringData(id), "actors": llx.ArrayData(actors, types.Dict),
	})
	require.NoError(t, err)
	return res.(*mqlAtlassianJiraProjectRole)
}

func TestProjectRoleUsersAndGroups(t *testing.T) {
	runtime := newTestRuntime()
	root, err := jiraRoot(runtime)
	require.NoError(t, err)
	jane, err := mqlJiraUser(runtime, &models.UserScheme{AccountID: "a1", DisplayName: "Jane", Active: true})
	require.NoError(t, err)
	admins, err := CreateResource(runtime, "atlassian.jira.group", map[string]*llx.RawData{
		"id": llx.StringData("g-1"), "name": llx.StringData("admins"),
	})
	require.NoError(t, err)
	_, _ = root.userList.get(func() ([]any, error) { return []any{jane.Value}, nil })
	_, _ = root.groupList.get(func() ([]any, error) { return []any{admins}, nil })

	role := testProjectRole(t, runtime, "PROJ/1", testRoleActors)
	users := role.GetUsers()
	require.NoError(t, users.Error)
	require.Len(t, users.Data, 2, "a repeated account is listed once, an actor without an account is not")
	assert.Same(t, jane.Value, users.Data[0])
	gone := users.Data[1].(*mqlAtlassianJiraUser)
	assert.Equal(t, "a9", gone.Id.Data)
	assert.Equal(t, "Gone", gone.Name.Data)
	assert.True(t, gone.Active.IsNull(), "an unlisted account's active state is unknown, not false")

	groups := role.GetGroups()
	require.NoError(t, groups.Error)
	require.Len(t, groups.Data, 2)
	assert.Same(t, admins, groups.Data[0])
	assert.Equal(t, "unlisted", groups.Data[1].(*mqlAtlassianJiraGroup).Name.Data)
}

func TestProjectRoleUsersRefused(t *testing.T) {
	runtime := newTestRuntime()
	root, err := jiraRoot(runtime)
	require.NoError(t, err)
	refuse := func() ([]any, error) {
		return nil, classifyAtlassianError(models.ErrInvalidStatusCode, &models.ResponseScheme{Code: 403})
	}
	_, _ = root.userList.get(refuse)
	_, _ = root.groupList.get(refuse)

	role := testProjectRole(t, runtime, "PROJ/1", testRoleActors)
	assert.ErrorIs(t, role.GetUsers().Error, llx.ErrForbidden)
	assert.ErrorIs(t, role.GetGroups().Error, llx.ErrForbidden)

	// A role without actors needs neither list.
	empty := testProjectRole(t, runtime, "PROJ/2", nil)
	require.NoError(t, empty.GetUsers().Error)
	assert.Empty(t, empty.GetUsers().Data)
	require.NoError(t, empty.GetGroups().Error)
	assert.Empty(t, empty.GetGroups().Data)
}
