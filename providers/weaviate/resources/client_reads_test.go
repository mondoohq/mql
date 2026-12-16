// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"net/http"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/providers/weaviate/connection"
)

// Synthetic: a GET /v1/nodes?output=verbose body shaped after the server's
// nodes status JSON; no live server was checked.
func TestNodes(t *testing.T) {
	srv := newTestServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		assert.Equal(t, "/v1/nodes", r.URL.Path)
		assert.Equal(t, "verbose", r.URL.Query().Get("output"))
		_, _ = w.Write([]byte(`{"nodes":[
			{"name":"node1","status":"HEALTHY","version":"1.38.0","gitHash":"abc123","operationalMode":"ReadWrite","stats":{"shardCount":3,"objectCount":42}},
			{"name":"node2","status":"UNHEALTHY"}
		]}`))
	}))
	defer srv.Close()

	list, err := testInstance(t, serverRuntime(t, srv)).nodes()
	require.NoError(t, err)
	require.Len(t, list, 2)
	n := list[0].(*mqlWeaviateNode)
	assert.Equal(t, "node1", n.Name.Data)
	assert.Equal(t, "HEALTHY", n.Status.Data)
	assert.Equal(t, "1.38.0", n.Version.Data)
	assert.Equal(t, "abc123", n.GitHash.Data)
	assert.Equal(t, int64(3), n.ShardCount.Data)
	assert.Equal(t, int64(42), n.ObjectCount.Data)
	assert.Equal(t, "ReadWrite", n.OperationalMode.Data)

	bare := list[1].(*mqlWeaviateNode)
	assert.Equal(t, int64(0), bare.ShardCount.Data)
	assert.True(t, bare.OperationalMode.IsNull(), "a node without a mode reads null")
}

// Synthetic: a GET /v1/users/db?includeLastUsedTime=true body shaped after the
// server's DB user JSON, with a never-used key as 1.38.9 reports it; no live
// server was checked.
func TestUsers(t *testing.T) {
	srv := newTestServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		assert.Equal(t, "/v1/users/db", r.URL.Path)
		assert.Equal(t, "true", r.URL.Query().Get("includeLastUsedTime"))
		_, _ = w.Write([]byte(`[
			{"userId":"ci-bot","dbUserType":"db_user","active":true,"createdAt":"2026-11-01T02:00:00.000Z","lastUsedAt":"2026-12-01T08:30:00.000Z","roles":["viewer","articleReader"]},
			{"userId":"fresh","dbUserType":"db_env_user","active":false,"createdAt":"2026-11-02T02:00:00.000Z","lastUsedAt":"0001-01-01T00:00:00.000Z","roles":[]}
		]`))
	}))
	defer srv.Close()

	list, err := testInstance(t, serverRuntime(t, srv)).users()
	require.NoError(t, err)
	require.Len(t, list, 2)
	u := list[0].(*mqlWeaviateUser)
	assert.Equal(t, "ci-bot", u.UserId.Data)
	assert.Equal(t, "db_user", u.UserType.Data)
	assert.True(t, u.Active.Data)
	assert.Equal(t, time.Date(2026, 11, 1, 2, 0, 0, 0, time.UTC), u.CreatedAt.Data.UTC())
	assert.Equal(t, time.Date(2026, 12, 1, 8, 30, 0, 0, time.UTC), u.LastUsedAt.Data.UTC())
	assert.Equal(t, []string{"viewer", "articleReader"}, u.cacheRoleNames)

	fresh := list[1].(*mqlWeaviateUser)
	assert.Equal(t, "db_env_user", fresh.UserType.Data)
	assert.False(t, fresh.Active.Data)
	assert.True(t, fresh.LastUsedAt.IsNull(), "a never-used key reads null")
	assert.Empty(t, fresh.cacheRoleNames)
}

// Synthetic: assignment bodies shaped after the server's user and group
// assignment JSON; no live server was checked.
func TestRoleAssignments(t *testing.T) {
	srv := newTestServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/authz/roles/articleReader/user-assignments":
			_, _ = w.Write([]byte(`[{"userId":"alice","userType":"db"},{"userId":"alice","userType":"oidc"},{"userId":"bob","userType":"db"}]`))
		case "/v1/authz/roles/articleReader/group-assignments":
			_, _ = w.Write([]byte(`[{"groupId":"eng","groupType":"oidc"},{"groupId":"eng","groupType":"oidc"},{"groupId":"ops","groupType":"oidc"}]`))
		default:
			t.Errorf("unexpected request %s", r.URL.Path)
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()
	rt := serverRuntime(t, srv)
	role, err := newWeaviateRole(rt, "http://weaviate.test:8080", &connection.Role{Name: "articleReader"})
	require.NoError(t, err)

	users, err := role.assignedUsers()
	require.NoError(t, err)
	assert.Equal(t, []any{"alice", "bob"}, users, "a user assigned under two types is listed once")

	groups, err := role.assignedGroups()
	require.NoError(t, err)
	require.Len(t, groups, 2, "a repeated group assignment is listed once")
	g := groups[0].(*mqlWeaviateGroup)
	assert.Equal(t, "eng", g.GroupId.Data)
	assert.Equal(t, "oidc", g.GroupType.Data)
}

// Synthetic: a GET /v1/authz/groups/oidc body; no live server was checked.
func TestKnownGroups(t *testing.T) {
	srv := newTestServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		assert.Equal(t, "/v1/authz/groups/oidc", r.URL.Path)
		_, _ = w.Write([]byte(`["eng","ops"]`))
	}))
	defer srv.Close()

	list, err := testInstance(t, serverRuntime(t, srv)).groups()
	require.NoError(t, err)
	require.Len(t, list, 2)
	assert.Equal(t, "eng", list[0].(*mqlWeaviateGroup).GroupId.Data)
	assert.Equal(t, "oidc", list[0].(*mqlWeaviateGroup).GroupType.Data)
	assert.Equal(t, "ops", list[1].(*mqlWeaviateGroup).GroupId.Data)
}
