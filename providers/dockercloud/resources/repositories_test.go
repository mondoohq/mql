// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"errors"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// repoRoutes are the repository endpoints.
// Synthetic: from https://docs.docker.com/reference/api/hub/latest/#tag/repositories/operation/listNamespaceRepositories
// and https://docs.docker.com/reference/api/hub/latest/#tag/repositories/operation/GetRepository; the
// per-team permission route follows the docker/terraform-provider-docker client.
func repoRoutes() map[string]string {
	routes := map[string]string{
		"/v2/namespaces/docker/repositories": `{"count":2,"next":null,"results":[
			{"name":"app","namespace":"docker","repository_type":"image","status":1,"status_description":"Active",
			 "description":"The app","is_private":false,"star_count":3,"pull_count":1500,
			 "last_updated":"2023-06-20T10:30:00Z","last_modified":null,"date_registered":"2022-01-15T08:00:00Z","storage_size":42},
			{"name":"Secret","namespace":"docker","repository_type":null,"status":1,"status_description":"active",
			 "description":null,"is_private":true,"star_count":0,"pull_count":0,
			 "last_updated":null,"last_modified":null,"date_registered":"2022-01-15T08:00:00Z"}]}`,
		"/v2/namespaces/docker/repositories/app": `{"name":"app","full_description":"# App",
			"immutable_tags_settings":{"enabled":true,"rules":["v.*"]}}`,
		"/v2/namespaces/docker/repositories/Secret": `{"name":"Secret","full_description":null}`,
		"/v2/repositories/docker/app/groups/11/":    `{"group_name":"dev","permission":"write","group_id":11}`,
		"/v2/namespaces/moby/repositories":          `{"count":1,"next":null,"results":[{"name":"own","namespace":"moby","is_private":false}]}`,
		"/v2/repositories/docker/Secret/groups/10/": `{"group_name":"owners","permission":"admin","group_id":10}`,
	}
	for k, v := range orgRoutes {
		routes[k] = v
	}
	return routes
}

func TestRepositories(t *testing.T) {
	runtime, hits := newCountingRuntime(t, "docker", repoRoutes())
	r := root(t, runtime)
	repos := r.GetRepositories()
	require.NoError(t, repos.Error)
	require.Len(t, repos.Data, 2)

	app := repos.Data[0].(*mqlDockercloudHubRepository)
	assert.Equal(t, "docker", app.Namespace.Data)
	assert.False(t, app.Private.Data)
	assert.Equal(t, "active", app.Status.Data, "status reads lowercase whatever the endpoint's case")
	assert.Equal(t, int64(1500), app.PullCount.Data)
	assert.Equal(t, int64(42), app.StorageSizeBytes.Data)
	assert.False(t, app.LastPushedAt.IsNull())
	assert.True(t, app.LastModifiedAt.IsNull())

	enabled := app.GetImmutableTagsEnabled()
	require.NoError(t, enabled.Error)
	assert.True(t, enabled.Data)
	rules := app.GetImmutableTagsRules()
	require.NoError(t, rules.Error)
	assert.Equal(t, []any{"v.*"}, rules.Data)
	fd := app.GetFullDescription()
	require.NoError(t, fd.Error)
	assert.Equal(t, "# App", fd.Data)

	secret := repos.Data[1].(*mqlDockercloudHubRepository)
	assert.True(t, secret.Private.Data)
	assert.Equal(t, "", secret.Description.Data)
	assert.True(t, secret.StorageSizeBytes.IsNull(), "absent storage size is null, not 0")
	assert.True(t, secret.LastPushedAt.IsNull(), "never pushed")
	// Synthetic: a repository whose detail carries no immutable tag settings; no target showed this.
	noImmutable := secret.GetImmutableTagsEnabled()
	require.NoError(t, noImmutable.Error)
	assert.True(t, noImmutable.IsNull(), "absent settings are null, not disabled")

	// The organization's repositories are the same resources as the root's,
	// read with one walk of the repository list.
	orgRepos := organization(t, runtime).GetRepositories()
	require.NoError(t, orgRepos.Error)
	assert.Same(t, app, orgRepos.Data[0])
	assert.Equal(t, int32(1), hits.count("/v2/namespaces/docker/repositories"))
}

func TestFetchConcurrently(t *testing.T) {
	// Synthetic: results keep the order of the input whatever order the calls finish in.
	items := []int{5, 1, 4, 2, 3}
	var inFlight, peak atomic.Int32
	out, err := fetchConcurrently(items, 2, func(n int) (int, error) {
		cur := inFlight.Add(1)
		for {
			p := peak.Load()
			if cur <= p || peak.CompareAndSwap(p, cur) {
				break
			}
		}
		time.Sleep(time.Duration(n) * time.Millisecond)
		inFlight.Add(-1)
		return n * 10, nil
	})
	require.NoError(t, err)
	assert.Equal(t, []int{50, 10, 40, 20, 30}, out)
	assert.LessOrEqual(t, peak.Load(), int32(2))

	// Synthetic: one failing call fails the whole list.
	_, err = fetchConcurrently(items, 2, func(n int) (int, error) {
		if n == 4 {
			return 0, errors.New("boom")
		}
		return n, nil
	})
	require.EqualError(t, err, "boom")
}

func TestRepositoryTeamPermissions(t *testing.T) {
	runtime := newFakeRuntime(t, "docker", repoRoutes())
	repos := root(t, runtime).GetRepositories()
	require.NoError(t, repos.Error)

	// Team 10 has no permission on app (404), team 11 has write.
	app := repos.Data[0].(*mqlDockercloudHubRepository)
	perms := app.GetTeamPermissions()
	require.NoError(t, perms.Error)
	require.Len(t, perms.Data, 1)
	p := perms.Data[0].(*mqlDockercloudHubRepositoryTeamPermission)
	assert.Equal(t, "write", p.Permission.Data)
	team := p.GetTeam()
	require.NoError(t, team.Error)
	assert.Equal(t, "dev", team.Data.Name.Data)

	secret := repos.Data[1].(*mqlDockercloudHubRepository)
	perms = secret.GetTeamPermissions()
	require.NoError(t, perms.Error)
	require.Len(t, perms.Data, 1)
	sp := perms.Data[0].(*mqlDockercloudHubRepositoryTeamPermission)
	assert.Equal(t, "admin", sp.Permission.Data)
	// Two repositories' permissions for different teams have distinct ids.
	assert.NotEqual(t, p.__id, sp.__id)
}

func TestAccountRepositoriesHaveNoTeams(t *testing.T) {
	runtime := newFakeRuntime(t, "", repoRoutes())
	repos := root(t, runtime).GetRepositories()
	require.NoError(t, repos.Error)
	require.Len(t, repos.Data, 1)
	own := repos.Data[0].(*mqlDockercloudHubRepository)
	assert.Equal(t, "moby", own.Namespace.Data)
	perms := own.GetTeamPermissions()
	require.NoError(t, perms.Error)
	assert.Empty(t, perms.Data)
}
