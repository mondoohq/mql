// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Synthetic: from https://buildkite.com/docs/apis/rest-api/clusters,
// https://buildkite.com/docs/apis/rest-api/clusters/queues and
// https://buildkite.com/docs/apis/rest-api/clusters/agent-tokens.
func TestClusterQueuesAndTokens(t *testing.T) {
	env := setupTestEnv(t)
	org := testOrg(t, env)
	env.json("/v2/organizations/acme/clusters", `[{"id":"c1","name":"Primary","default_queue_id":"q1","maintainers":{"users":[],"teams":[]}}]`)
	env.json("/v2/organizations/acme/clusters/c1/queues", `[
	  {"id":"q1","key":"default","dispatch_paused":false,"retry_agent_affinity":"prefer-warmest"},
	  {"id":"q2","key":"deploy","dispatch_paused":true,"dispatch_paused_note":"freeze"}
	]`)
	env.json("/v2/organizations/acme/clusters/c1/tokens", `[
	  {"id":"t1","description":"deploy agents","allowed_ip_addresses":"192.0.2.0/24 198.51.100.0/24","allow_all_queues":false,"allowed_queue_ids":["q2"],"expires_at":"2030-01-01T00:00:00Z","token":"SECRETAGENTTOKEN"},
	  {"id":"t2","description":"legacy","allowed_ip_addresses":null,"expires_at":null}
	]`)
	clusters := org.GetClusters()
	require.NoError(t, clusters.Error)
	require.Len(t, clusters.Data, 1)
	cl := clusters.Data[0].(*mqlBuildkiteCluster)

	dq := cl.GetDefaultQueue()
	require.NoError(t, dq.Error)
	assert.Equal(t, "default", dq.Data.Key.Data)
	assert.Same(t, cl, dq.Data.GetCluster().Data)

	tokens := cl.GetAgentTokens()
	require.NoError(t, tokens.Error)
	require.Len(t, tokens.Data, 2)
	t1 := tokens.Data[0].(*mqlBuildkiteClusterAgentToken)
	t2 := tokens.Data[1].(*mqlBuildkiteClusterAgentToken)
	assert.Equal(t, []any{"192.0.2.0/24", "198.51.100.0/24"}, t1.AllowedIpAddresses.Data)
	assert.False(t, t1.AllowAllQueues.Data)
	queues := t1.GetAllowedQueues()
	require.NoError(t, queues.Error)
	require.Len(t, queues.Data, 1)
	assert.Equal(t, "deploy", queues.Data[0].(*mqlBuildkiteClusterQueue).Key.Data)

	assert.Equal(t, []any{}, t2.AllowedIpAddresses.Data)
	assert.True(t, t2.ExpiresAt.IsNull())
	// The API did not say whether the token may join every queue.
	assert.True(t, t2.AllowAllQueues.IsNull())
}

func TestClusterWithoutDefaultQueue(t *testing.T) {
	env := setupTestEnv(t)
	org := testOrg(t, env)
	env.json("/v2/organizations/acme/clusters", `[{"id":"c1","name":"Empty","default_queue_id":null}]`)
	cl := org.GetClusters().Data[0].(*mqlBuildkiteCluster)
	assert.True(t, cl.GetDefaultQueue().IsNull())
	users := cl.GetMaintainerUsers()
	require.NoError(t, users.Error)
	assert.Empty(t, users.Data)
}

// Synthetic: cluster maintainers shaped like
// https://buildkite.com/docs/apis/rest-api/clusters/maintainers (an entry with
// an actor) and a bare id entry; no target showed this.
func TestClusterMaintainers(t *testing.T) {
	env := setupTestEnv(t)
	org := testOrg(t, env)
	env.json("/v2/organizations/acme/clusters", `[{"id":"c1","name":"Primary","maintainers":{
	  "users":[{"id":"perm-1","actor":{"id":"u1","type":"user"}},{"id":"perm-2","actor":{"id":"u-gone","type":"user"}}],
	  "teams":[{"id":"t1"}]}}]`)
	env.json("/v2/organizations/acme/teams", `[{"id":"t1","name":"Platform","slug":"platform","privacy":"VISIBLE"}]`)
	env.gql["Members"] = `{"data":{"organization":{"list":{"pageInfo":{"hasNextPage":false},"edges":[
	  {"node":{"uuid":"m1","role":"ADMIN","user":{"uuid":"u1","name":"Jane","email":"jane@example.com"}}}
	]}}}}`
	cl := org.GetClusters().Data[0].(*mqlBuildkiteCluster)

	users := cl.GetMaintainerUsers()
	require.NoError(t, users.Error)
	require.Len(t, users.Data, 1, "a maintainer who is no longer a member is skipped")
	assert.Equal(t, "jane@example.com", users.Data[0].(*mqlBuildkiteOrganizationMember).Email.Data)

	teams := cl.GetMaintainerTeams()
	require.NoError(t, teams.Error)
	require.Len(t, teams.Data, 1)
	assert.Equal(t, "platform", teams.Data[0].(*mqlBuildkiteTeam).Slug.Data)
}

// Synthetic: actor and bare id entries, and malformed ones; no target showed
// this.
func TestMaintainerIDs(t *testing.T) {
	m := map[string]any{"users": []any{
		map[string]any{"id": "perm-1", "actor": map[string]any{"id": "u1"}},
		map[string]any{"id": "u2"},
		"not an object",
		map[string]any{"actor": map[string]any{}},
	}}
	assert.Equal(t, []string{"u1", "u2"}, maintainerIDs(m, "users"))
	assert.Equal(t, []string{}, maintainerIDs(m, "teams"))
	assert.Equal(t, []string{}, maintainerIDs(nil, "users"))
}
