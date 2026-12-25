// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"net/http"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestRepositoryConcurrencyGroups(t *testing.T) {
	runtime := runtimeOr404(t, map[string]githubReply{
		// Measured: the list on api.github.com, 2026-12-24. A group name
		// carries a ref, so it contains slashes.
		"/api/v3/repos/o/r/actions/concurrency_groups": {http.StatusOK, `{"total_count":2,"concurrency_groups":[
			{"group_name":"lint-refs/heads/main","last_acquired_at":"2026-12-24T18:05:06Z"},
			{"group_name":"ended"}]}`},
		// Synthetic: shaped after the REST reference; no group was active when
		// its members were read. Two jobs of one run share the group.
		"/api/v3/repos/o/r/actions/concurrency_groups/lint-refs/heads/main": {http.StatusOK, `{"group_name":"lint-refs/heads/main","group_members":[
			{"run_id":100,"run_name":"Lint","job_id":1,"job_name":"a","status":"in_progress","position":0},
			{"run_id":100,"run_name":"Lint","job_id":2,"job_name":"b","status":"pending","position":1},
			{"run_id":101,"run_name":"Lint","status":"pending"}]}`},
		"/api/v3/repos/o/r/actions/runs/100": {http.StatusOK, `{"id":100,"event":"push","status":"in_progress"}`},
	})
	groups := testServerRepo(runtime).GetConcurrencyGroups()
	require.NoError(t, groups.Error)
	require.Len(t, groups.Data, 2)

	group := groups.Data[0].(*mqlGithubConcurrencyGroup)
	assert.False(t, group.LastAcquiredAt.IsNull())
	members := group.GetMembers()
	require.NoError(t, members.Error)
	require.Len(t, members.Data, 3)
	first := members.Data[0].(*mqlGithubConcurrencyGroupMember)
	assert.Equal(t, "a", first.JobName.Data)
	assert.False(t, first.Position.IsNull(), "position 0 is reported")
	assert.Equal(t, "push", first.GetRun().Data.Event.Data)
	second := members.Data[1].(*mqlGithubConcurrencyGroupMember)
	assert.Equal(t, "b", second.JobName.Data, "jobs of one run stay distinct")
	third := members.Data[2].(*mqlGithubConcurrencyGroupMember)
	assert.True(t, third.JobName.IsNull())
	assert.True(t, third.Position.IsNull())
	assert.True(t, third.GetRun().IsNull(), "run 101 is gone")

	ended := groups.Data[1].(*mqlGithubConcurrencyGroup)
	assert.True(t, ended.LastAcquiredAt.IsNull())
	assert.True(t, ended.GetMembers().IsNull())
}
