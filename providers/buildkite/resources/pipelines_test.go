// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"net/http"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/llx"
)

func TestPipelineArgsFlattensProviderSettings(t *testing.T) {
	rec := decode[pipelineRecord](t, pipelinePayload)
	args := pipelineArgs(&rec)
	assert.Equal(t, "github", args["repositoryProvider"].Value)
	assert.Equal(t, false, args["buildPullRequestForks"].Value)
	assert.Equal(t, true, args["buildPullRequests"].Value)
	assert.Equal(t, true, args["publishCommitStatus"].Value)
	assert.Equal(t, "code", args["triggerMode"].Value)
	assert.Equal(t, true, args["skipIntermediateBuilds"].Value)
	assert.Equal(t, false, args["cancelIntermediateBuilds"].Value)
	assert.Equal(t, int64(3), args["stepCount"].Value)
	assert.Equal(t, []any{"script", "waiter"}, args["stepTypes"].Value)
	assert.Equal(t, false, args["archived"].Value)
	// Settings the GitHub payload does not carry are null, not false.
	assert.Equal(t, llx.NilData, args["filterEnabled"])
	assert.Equal(t, llx.NilData, args["prefixPullRequestForkBranchNames"])
	assert.Equal(t, llx.NilData, args["defaultTimeoutMinutes"])
}

// Synthetic: a pipeline built from a plain git repository has no provider
// settings; no target showed this.
func TestPipelineArgsWithoutProvider(t *testing.T) {
	rec := decode[pipelineRecord](t, `{"id":"p1","slug":"s","visibility":"public","archived_at":"2024-01-02T03:04:05Z"}`)
	args := pipelineArgs(&rec)
	assert.Equal(t, llx.NilData, args["repositoryProvider"])
	assert.Equal(t, llx.NilData, args["providerSettings"])
	assert.Equal(t, llx.NilData, args["buildPullRequestForks"])
	assert.Equal(t, llx.NilData, args["skipIntermediateBuilds"])
	assert.Equal(t, true, args["archived"].Value)
	assert.Equal(t, int64(0), args["stepCount"].Value)
	assert.Equal(t, []any{}, args["stepTypes"].Value)
}

// Synthetic: two pipelines from https://buildkite.com/docs/apis/rest-api/pipelines,
// one clustered and one not.
func servePipelines(env *testEnv) {
	env.json("/v2/organizations/acme/pipelines", "["+pipelinePayload+`,{"id":"p2","slug":"docs","visibility":"public","cluster_id":null,"provider":{"id":"git","settings":{}}}]`)
	env.json("/v2/organizations/acme/clusters", `[{"id":"42f1a7da-812d-4430-93d8-1cc7c33a6bcf","name":"Primary cluster","default_queue_id":null}]`)
}

func TestPipelinesResolveCluster(t *testing.T) {
	env := setupTestEnv(t)
	org := testOrg(t, env)
	servePipelines(env)
	list := org.GetPipelines()
	require.NoError(t, list.Error)
	require.Len(t, list.Data, 2)

	p1 := list.Data[0].(*mqlBuildkitePipeline)
	assert.Equal(t, "my-pipeline", p1.Slug.Data)
	assert.False(t, p1.BuildPullRequestForks.Data)
	cl := p1.GetCluster()
	require.NoError(t, cl.Error)
	require.NotNil(t, cl.Data)
	assert.Equal(t, "Primary cluster", cl.Data.Name.Data)

	p2 := list.Data[1].(*mqlBuildkitePipeline)
	assert.Equal(t, "public", p2.Visibility.Data)
	assert.True(t, p2.GetCluster().IsNull())
	// A provider without the fork setting reports null, not false.
	assert.True(t, p2.BuildPullRequestForks.IsNull())

	// The reverse edge lists only the clustered pipeline.
	pipes := cl.Data.GetPipelines()
	require.NoError(t, pipes.Error)
	require.Len(t, pipes.Data, 1)
	assert.Same(t, p1, pipes.Data[0])
}

func TestPipelinesRefused(t *testing.T) {
	env := setupTestEnv(t)
	org := testOrg(t, env)
	env.status("/v2/organizations/acme/pipelines", http.StatusForbidden)
	list := org.GetPipelines()
	require.Error(t, list.Error)
	assert.Equal(t, llx.ErrorKind_ERROR_KIND_FORBIDDEN, llx.KindOf(list.Error))
}

// Synthetic: from https://buildkite.com/docs/apis/rest-api/pipeline-schedules.
func TestPipelineSchedules(t *testing.T) {
	env := setupTestEnv(t)
	org := testOrg(t, env)
	servePipelines(env)
	env.json("/v2/organizations/acme/pipelines/my-pipeline/schedules", `[{"id":"sch1","label":"Nightly","cronline":"0 0 * * *","branch":"main","env":{"TOKEN":"SECRETENVVALUE"},"enabled":false,"failed_at":null}]`)
	p := org.GetPipelines().Data[0].(*mqlBuildkitePipeline)
	list := p.GetSchedules()
	require.NoError(t, list.Error)
	require.Len(t, list.Data, 1)
	s := list.Data[0].(*mqlBuildkitePipelineSchedule)
	assert.False(t, s.Enabled.Data)
	assert.Equal(t, []any{"TOKEN"}, s.EnvNames.Data)
	assert.True(t, s.FailedAt.IsNull())
	assert.Same(t, p, s.GetPipeline().Data)
}
