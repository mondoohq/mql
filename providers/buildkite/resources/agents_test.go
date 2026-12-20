// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestHasJob(t *testing.T) {
	assert.False(t, hasJob(nil))
	assert.False(t, hasJob([]byte("null")))
	assert.True(t, hasJob([]byte(`{"id":"j"}`)))
}

// Synthetic: from https://buildkite.com/docs/apis/rest-api/agents.
func TestOrganizationAgents(t *testing.T) {
	env := setupTestEnv(t)
	org := testOrg(t, env)
	env.json("/v2/organizations/acme/agents", `[
	  {"id":"a1","name":"busy","connection_state":"connected","version":"3.71.0","hostname":"h1","meta_data":["queue=default"],"job":{"id":"j"},"paused":false},
	  {"id":"a2","name":"idle","connection_state":"connected","version":"3.40.0","hostname":"h2","meta_data":[],"job":null}
	]`)
	list := org.GetAgents()
	require.NoError(t, list.Error)
	require.Len(t, list.Data, 2)
	a1 := list.Data[0].(*mqlBuildkiteAgent)
	a2 := list.Data[1].(*mqlBuildkiteAgent)
	assert.Equal(t, "3.71.0", a1.Version.Data)
	assert.True(t, a1.Busy.Data)
	assert.False(t, a1.Paused.Data)
	assert.Equal(t, []any{"queue=default"}, a1.Tags.Data)
	assert.False(t, a2.Busy.Data)
	assert.True(t, a2.Paused.IsNull())
	assert.True(t, a2.Os.IsNull())
}

// Synthetic: GraphQL Agent.clusterQueue shaped by the schema at
// https://buildkite.com/docs/apis/graphql-api; agents and clusters from the
// REST docs. No target showed this.
func TestAgentClusterAndQueue(t *testing.T) {
	env := setupTestEnv(t)
	org := testOrg(t, env)
	env.json("/v2/organizations/acme/agents", `[
	  {"id":"a1","name":"clustered","connection_state":"connected"},
	  {"id":"a2","name":"unclustered","connection_state":"connected","meta_data":["queue=default"]},
	  {"id":"a3","name":"joined after the walk","connection_state":"connected"}
	]`)
	env.json("/v2/organizations/acme/clusters", `[{"id":"c1","name":"Primary","default_queue_id":"q1"}]`)
	env.json("/v2/organizations/acme/clusters/c1/queues", `[{"id":"q1","key":"default"},{"id":"q2","key":"deploy"}]`)
	var placementCalls atomic.Int32
	env.gql["AgentPlacements"] = `{"data":{"organization":{"list":{"pageInfo":{"hasNextPage":false},"edges":[
	  {"node":{"uuid":"a1","clusterQueue":{"uuid":"q2","cluster":{"uuid":"c1"}}}},
	  {"node":{"uuid":"a2","clusterQueue":null}}
	]}}}}`
	env.onGQL = func(op string) {
		if op == "AgentPlacements" {
			placementCalls.Add(1)
		}
	}
	list := org.GetAgents()
	require.NoError(t, list.Error)
	require.Len(t, list.Data, 3)
	a1 := list.Data[0].(*mqlBuildkiteAgent)
	a2 := list.Data[1].(*mqlBuildkiteAgent)
	a3 := list.Data[2].(*mqlBuildkiteAgent)

	cl := a1.GetCluster()
	require.NoError(t, cl.Error)
	assert.Equal(t, "Primary", cl.Data.Name.Data)
	q := a1.GetClusterQueue()
	require.NoError(t, q.Error)
	assert.Equal(t, "deploy", q.Data.Key.Data)

	assert.True(t, a2.GetCluster().IsNull())
	assert.True(t, a2.GetClusterQueue().IsNull())
	assert.True(t, a3.GetClusterQueue().IsNull(), "an agent the GraphQL walk did not see is null")
	assert.Equal(t, int32(1), placementCalls.Load(), "placements are read once for all agents")
}

// Synthetic: a placement list with an agent whose queue names no cluster; no
// target showed this.
func TestPlacementIndex(t *testing.T) {
	recs := decode[[]*agentPlacementRecord](t, `[
	  {"uuid":"a1","clusterQueue":{"uuid":"q1","cluster":{"uuid":"c1"}}},
	  {"uuid":"a2","clusterQueue":{"uuid":"q2","cluster":null}},
	  {"uuid":"a3"}
	]`)
	idx := placementIndex(recs)
	assert.Equal(t, agentPlacement{clusterID: "c1", queueID: "q1"}, idx["a1"])
	assert.Equal(t, agentPlacement{queueID: "q2"}, idx["a2"])
	assert.Equal(t, agentPlacement{}, idx["a3"])
	_, ok := idx["a4"]
	assert.False(t, ok)
}

// Synthetic: GraphQL Organization.agentTokens, shaped by the schema at
// https://buildkite.com/docs/apis/graphql-api; no target showed this.
func TestOrganizationAgentTokens(t *testing.T) {
	env := setupTestEnv(t)
	org := testOrg(t, env)
	env.gql["AgentTokens"] = `{"data":{"organization":{"list":{"pageInfo":{"hasNextPage":false},"edges":[
	  {"node":{"uuid":"t1","description":"Default","public":false,"createdAt":"2020-01-01T00:00:00Z","revokedAt":null}},
	  {"node":{"uuid":"t2","description":"Old","public":true,"createdAt":"2019-01-01T00:00:00Z","revokedAt":"2021-01-01T00:00:00Z","revokedReason":"rotated"}}
	]}}}}`
	list := org.GetAgentTokens()
	require.NoError(t, list.Error)
	require.Len(t, list.Data, 2)
	t1 := list.Data[0].(*mqlBuildkiteAgentToken)
	t2 := list.Data[1].(*mqlBuildkiteAgentToken)
	assert.False(t, t1.Revoked.Data)
	assert.True(t, t1.RevokedAt.IsNull())
	assert.True(t, t2.Revoked.Data)
	assert.Equal(t, "rotated", t2.RevokedReason.Data)
}

// Synthetic: GraphQL OrganizationAPIAccessToken and OrganizationMember, shaped
// by the schema at https://buildkite.com/docs/apis/graphql-api.
func TestOrganizationAPIAccessTokensResolveOwner(t *testing.T) {
	env := setupTestEnv(t)
	org := testOrg(t, env)
	env.gql["APIAccessTokens"] = `{"data":{"organization":{"list":{"pageInfo":{"hasNextPage":false},"edges":[
	  {"node":{"uuid":"k1","description":"ci","scopes":["READ_PIPELINES","WRITE_BUILDS"],"expiresAt":null,
	    "createdAt":"2024-01-01T00:00:00Z","lastAccessedAt":"2026-12-01T00:00:00Z","ipAddress":"192.0.2.10","owner":{"uuid":"u1"}}},
	  {"node":{"uuid":"k2","scopes":[],"createdAt":"2024-01-01T00:00:00Z","owner":{"uuid":"gone"}}}
	]}}}}`
	env.gql["Members"] = `{"data":{"organization":{"list":{"pageInfo":{"hasNextPage":false},"edges":[
	  {"node":{"uuid":"m1","role":"ADMIN","createdAt":"2024-01-01T00:00:00Z","sso":{"mode":"REQUIRED"},
	    "security":{"twoFactorEnabled":true,"passwordProtected":true},"user":{"uuid":"u1","name":"Jane","email":"jane@example.com"}}}
	]}}}}`
	list := org.GetApiAccessTokens()
	require.NoError(t, list.Error)
	require.Len(t, list.Data, 2)
	k1 := list.Data[0].(*mqlBuildkiteApiAccessToken)
	assert.Equal(t, []any{"read_pipelines", "write_builds"}, k1.Scopes.Data, "GraphQL enum scopes read the way REST writes them")
	assert.True(t, k1.ExpiresAt.IsNull())
	assert.Equal(t, "192.0.2.10", k1.LastIpAddress.Data)
	owner := k1.GetOwner()
	require.NoError(t, owner.Error)
	assert.Equal(t, "jane@example.com", owner.Data.Email.Data)
	assert.Equal(t, "REQUIRED", owner.Data.SsoMode.Data)
	// An owner who is no longer a member resolves to null.
	assert.True(t, list.Data[1].(*mqlBuildkiteApiAccessToken).GetOwner().IsNull())
	assert.Equal(t, "2026-12-01T00:00:00Z", k1.LastUsedAt.Data.Format(time.RFC3339))

	// Reverse edge: the member lists the tokens they own.
	owned := owner.Data.GetApiAccessTokens()
	require.NoError(t, owned.Error)
	require.Len(t, owned.Data, 1)
	assert.Same(t, k1, owned.Data[0])
}

// Synthetic: from https://buildkite.com/docs/apis/rest-api/access-token.
func TestAccessTokenInit(t *testing.T) {
	env := setupTestEnv(t)
	env.json("/v2/access-token", `{"uuid":"tok1","scopes":["read_pipelines"],"description":"scanner","created_at":"2025-01-01T00:00:00Z","expires_at":null,"user":{"name":"Jane","email":"jane@example.com"}}`)
	env.gql["Members"] = `{"data":{"organization":{"list":{"pageInfo":{"hasNextPage":false},"edges":[
	  {"node":{"uuid":"m1","role":"ADMIN","user":{"uuid":"u1","name":"Jane","email":"Jane@Example.com"}}}
	]}}}}`
	testOrg(t, env)
	res, err := NewResource(env.Runtime, "buildkite.accessToken", nil)
	require.NoError(t, err)
	tok := res.(*mqlBuildkiteAccessToken)
	assert.Equal(t, []any{"read_pipelines"}, tok.Scopes.Data)
	assert.True(t, tok.ExpiresAt.IsNull())
	owner := tok.GetOwner()
	require.NoError(t, owner.Error)
	assert.Equal(t, "u1", owner.Data.UserId.Data, "the owner is matched by email, ignoring case")
}

// Synthetic: a token whose answer names no user; no target showed this.
func TestAccessTokenWithoutUser(t *testing.T) {
	env := setupTestEnv(t)
	env.json("/v2/access-token", `{"uuid":"tok2","scopes":[]}`)
	res, err := NewResource(env.Runtime, "buildkite.accessToken", nil)
	require.NoError(t, err)
	assert.True(t, res.(*mqlBuildkiteAccessToken).GetOwner().IsNull())
}

// Synthetic: from https://buildkite.com/docs/apis/rest-api/test-engine/suites.
func TestOrganizationTestSuites(t *testing.T) {
	env := setupTestEnv(t)
	org := testOrg(t, env)
	env.json("/v2/analytics/organizations/acme/suites", `[
	  {"id":"s1","slug":"web","name":"Web","default_branch":"main","oidc_policy":{"statements":[]}},
	  {"id":"s2","slug":"api","name":"API","oidc_policy":null}
	]`)
	list := org.GetTestSuites()
	require.NoError(t, list.Error)
	require.Len(t, list.Data, 2)
	assert.Equal(t, map[string]any{"statements": []any{}}, list.Data[0].(*mqlBuildkiteTestSuite).OidcPolicy.Data)
	assert.True(t, list.Data[1].(*mqlBuildkiteTestSuite).OidcPolicy.IsNull())
}

// Synthetic: GraphQL Rule, shaped by the schema at
// https://buildkite.com/docs/apis/graphql-api; pipelines from
// https://buildkite.com/docs/apis/rest-api/pipelines.
func TestOrganizationRulesResolvePipelines(t *testing.T) {
	env := setupTestEnv(t)
	org := testOrg(t, env)
	servePipelines(env)
	env.gql["Rules"] = `{"data":{"organization":{"list":{"pageInfo":{"hasNextPage":false},"edges":[
	  {"node":{"uuid":"r1","type":"pipeline.trigger_build.pipeline","document":{"rule":"pipeline.trigger_build.pipeline","value":{"source_pipeline":"849411f9-9e6d-4739-a0d8-e247088e9b52","target_pipeline":"p2"}},
	    "effect":"ALLOW","action":"TRIGGER_BUILD","sourceType":"PIPELINE","targetType":"PIPELINE",
	    "source":{"uuid":"849411f9-9e6d-4739-a0d8-e247088e9b52"},"target":{"uuid":"p2"}}}
	]}}}}`
	list := org.GetRules()
	require.NoError(t, list.Error)
	require.Len(t, list.Data, 1)
	r := list.Data[0].(*mqlBuildkiteOrganizationRule)
	assert.Equal(t, "TRIGGER_BUILD", r.Action.Data)
	assert.Equal(t, "p2", r.Value.Data.(map[string]any)["target_pipeline"])
	assert.Equal(t, "my-pipeline", r.GetSourcePipeline().Data.Slug.Data)
	assert.Equal(t, "docs", r.GetTargetPipeline().Data.Slug.Data)
}
