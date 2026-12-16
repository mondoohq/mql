// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/llx"
)

func TestIsFolderClass(t *testing.T) {
	tests := []struct {
		class string
		want  bool
	}{
		// Measured: Jenkins 2.580.3 in Docker, 2026-12-16. Both export "jobs"
		// and answer for /credentials/store/folder; a freestyle job answers
		// 404 for it.
		{class: "com.cloudbees.hudson.plugins.folder.Folder", want: true},
		{class: "org.jenkinsci.plugins.workflow.multibranch.WorkflowMultiBranchProject", want: true},
		{class: "hudson.model.FreeStyleProject", want: false},
		// Measured: testdata/admin.json, a pipeline job.
		{class: "org.jenkinsci.plugins.workflow.job.WorkflowJob", want: false},
		// Synthetic: an organization folder, from the branch-api source; no
		// target showed one.
		{class: "jenkins.branch.OrganizationFolder", want: true},
		// Synthetic: a class-less response must not be mistaken for a
		// folder, or the credential walk would read a store that does not
		// exist and report it as hidden.
		{class: "", want: false},
	}

	for _, tc := range tests {
		t.Run(tc.class, func(t *testing.T) {
			if got := isFolderClass(tc.class); got != tc.want {
				t.Errorf("isFolderClass(%q) = %v, want %v", tc.class, got, tc.want)
			}
		})
	}
}

// Synthetic: the shape of the query for a few depths.
func TestJobsTreeQueryNestsRequestedDepth(t *testing.T) {
	// The whole job tree arrives in one request, so the nesting depth of this
	// query is the only thing that decides whether jobs inside folders are
	// seen at all. depth=n yields n+1 levels of `jobs[...]`.
	for _, depth := range []int{0, 1, 3, jobRecursionDepth} {
		t.Run(fmt.Sprintf("depth-%d", depth), func(t *testing.T) {
			q := jobsTreeQuery(depth)

			if got := strings.Count(q, "jobs["); got != depth+1 {
				t.Errorf("depth %d: got %d jobs[ levels, want %d", depth, got, depth+1)
			}
			if got := strings.Count(q, jobTreeFields); got != depth+1 {
				t.Errorf("depth %d: field set repeated %d times, want %d", depth, got, depth+1)
			}
			if opens, closes := strings.Count(q, "["), strings.Count(q, "]"); opens != closes {
				t.Errorf("depth %d: unbalanced brackets (%d open, %d close) in %q", depth, opens, closes, q)
			}
			if !strings.HasPrefix(q, "jobs[") || !strings.HasSuffix(q, "]") {
				t.Errorf("depth %d: query should be a single jobs[...] block, got %q", depth, q)
			}
			// builtOn and disabled must be requested at every level, or a
			// nested job's flags come back absent and read as unknown.
			if !strings.Contains(jobTreeFields, "builtOn") || !strings.Contains(jobTreeFields, "disabled") {
				t.Errorf("job tree fields must request builtOn and disabled, got %q", jobTreeFields)
			}
		})
	}
}

func recordedJobs(t *testing.T, root *mqlJenkins) map[string]*mqlJenkinsJob {
	t.Helper()
	jobs := root.GetJobs()
	require.NoError(t, jobs.Error)
	out := map[string]*mqlJenkinsJob{}
	for _, j := range jobs.Data {
		mj := j.(*mqlJenkinsJob)
		out[mj.GetFullName().Data] = mj
	}
	return out
}

// Measured: Jenkins 2.580.3 in Docker, testdata/admin.json (the recording carries no date).
func TestRecordedAdmin_Jobs(t *testing.T) {
	jobs := recordedJobs(t, recordedRoot(t, newRecordedRuntime(t, "admin.json")))

	names := make([]string, 0, len(jobs))
	for n := range jobs {
		names = append(names, n)
	}
	sort.Strings(names)
	assert.Equal(t, []string{
		"empty-folder", "hello", "legacy-job", "on-agent", "pipe",
		"team-a", "team-a/deploy-service", "team-a/sub dir", "team-a/sub dir/nested pipe",
	}, names)

	hello := jobs["hello"]
	assert.Equal(t, "hudson.model.FreeStyleProject", hello.GetClass().Data)
	assert.Equal(t, "Says hello", hello.GetDescription().Data)
	assert.True(t, hello.GetBuildable().Data)
	assert.False(t, hello.GetDisabled().Data)
	assert.Equal(t, int64(1), hello.GetLastBuildNumber().Data)
	assert.Equal(t, int64(1), hello.GetLastSuccessfulBuildNumber().Data)
	assert.Equal(t, int64(0), hello.GetLastFailedBuildNumber().Data)

	legacy := jobs["legacy-job"]
	assert.True(t, legacy.GetDisabled().Data)
	assert.False(t, legacy.GetBuildable().Data)

	// A folder exports neither buildable nor disabled: both stay null.
	folder := jobs["team-a/sub dir"]
	assert.Equal(t, "com.cloudbees.hudson.plugins.folder.Folder", folder.GetClass().Data)
	assert.True(t, folder.GetBuildable().IsNull())
	assert.True(t, folder.GetDisabled().IsNull())
	assert.Equal(t, "sub dir", folder.GetName().Data)

	nested := jobs["team-a/sub dir/nested pipe"]
	assert.Equal(t, "org.jenkinsci.plugins.workflow.job.WorkflowJob", nested.GetClass().Data)
	assert.Contains(t, nested.GetUrl().Data, "/job/team-a/job/sub%20dir/job/nested%20pipe/")
}

// Measured: Jenkins 2.580.3 in Docker, testdata/admin.json (the recording carries no date).
func TestRecordedAdmin_JobNode(t *testing.T) {
	jobs := recordedJobs(t, recordedRoot(t, newRecordedRuntime(t, "admin.json")))

	// The freestyle build ran on the controller: builtOn is "".
	node := jobs["hello"].GetNode()
	require.NoError(t, node.Error)
	require.NotNil(t, node.Data)
	assert.Equal(t, builtInNodeDisplayName, node.Data.GetName().Data)
	assert.True(t, node.Data.GetIsController().Data)

	// A pipeline build does not export builtOn: the node is unknown.
	pipe := jobs["pipe"].GetNode()
	require.NoError(t, pipe.Error)
	assert.True(t, pipe.IsNull())

	// A job that never built has no node.
	never := jobs["on-agent"].GetNode()
	require.NoError(t, never.Error)
	assert.True(t, never.IsNull())
}

// A build that ran on an agent removed since then has no node, and is not an
// error; any other failure to resolve the node is.
// Measured: Jenkins 2.580.3 in Docker, testdata/admin.json (the recording carries no date).
// The removed agent is synthetic: the recording has no build that ran on one.
func TestRecordedAdmin_JobNodeRemoved(t *testing.T) {
	runtime := newRecordedRuntime(t, "admin.json")
	jobs := recordedJobs(t, recordedRoot(t, runtime))

	_, err := NewResource(runtime, "jenkins.node", map[string]*llx.RawData{"name": llx.StringData("gone-agent")})
	require.Error(t, err)
	assert.ErrorIs(t, err, errNodeNotFound)

	job := jobs["on-agent"]
	gone := "gone-agent"
	job.cacheHasLastBuild = true
	job.cacheBuiltOn = &gone
	node := job.GetNode()
	require.NoError(t, node.Error)
	assert.True(t, node.IsNull())
}

// Measured: Jenkins 2.580.3 in Docker, testdata/auditor.json (the recording carries no date).
func TestRecordedAuditor_JobsAndNodesReadable(t *testing.T) {
	root := recordedRoot(t, newRecordedRuntime(t, "auditor.json"))
	jobs := recordedJobs(t, root)
	assert.Len(t, jobs, 9)
	nodes := root.GetNodes()
	require.NoError(t, nodes.Error)
	assert.Len(t, nodes.Data, 3)
}

// Synthetic: a container exports "jobs" even when it is empty, a plain job
// does not; the shapes are the ones measured on Jenkins 2.580.3 (2026-12-16).
func TestJobIsContainer(t *testing.T) {
	var jobs []jenkinsJobData
	require.NoError(t, json.Unmarshal([]byte(`[
		{"_class": "example.SomeNewFolderType", "name": "empty", "jobs": []},
		{"_class": "hudson.model.FreeStyleProject", "name": "leaf"},
		{"_class": "com.cloudbees.hudson.plugins.folder.Folder", "name": "unread"}
	]`), &jobs))

	// The "jobs" key decides, whatever the class is.
	assert.True(t, jobs[0].isContainer())
	assert.False(t, jobs[1].isContainer())
	// Read without its children (the last level of a query): the class decides.
	assert.True(t, jobs[2].isContainer())
}

// Synthetic: a tree deeper than one query reaches, with a query depth of 1 in
// place of the real one, so each answer holds two levels.
func TestCompleteJobTreeReadsBelowTheLastLevel(t *testing.T) {
	const folder = "com.cloudbees.hudson.plugins.folder.Folder"
	const freestyle = "hudson.model.FreeStyleProject"

	// The root query returned a and, without children, a/b and a/leaf.
	jobs := []jenkinsJobData{{
		Name: "a", FullName: "a", Class: folder,
		Jobs: []jenkinsJobData{
			{Name: "b", FullName: "a/b", Class: folder},
			{Name: "leaf", FullName: "a/leaf", Class: freestyle},
		},
	}}
	answers := map[string][]jenkinsJobData{
		"/job/a/job/b": {{
			Name: "c c", FullName: "a/b/c c", Class: folder,
			Jobs: []jenkinsJobData{{Name: "d", FullName: "a/b/c c/d", Class: folder}},
		}},
		// An empty folder: the answer has no jobs.
		"/job/a/job/b/job/c%20c/job/d": nil,
	}
	var asked []string
	fetch := func(endpoint string) ([]jenkinsJobData, error) {
		asked = append(asked, endpoint)
		children, ok := answers[endpoint]
		if !ok {
			return nil, fmt.Errorf("unexpected request for %s", endpoint)
		}
		return children, nil
	}

	require.NoError(t, completeJobTree(fetch, jobs, 0, 1))

	// Only the folders at the last level of an answer are read again: not
	// a (its children arrived), and not the plain job a/leaf.
	assert.Equal(t, []string{"/job/a/job/b", "/job/a/job/b/job/c%20c/job/d"}, asked)

	d := findJob(jobs, "a/b/c c/d")
	require.NotNil(t, d)
	// Read and empty, which is not the same as never read.
	assert.NotNil(t, d.Jobs)
	assert.Empty(t, d.Jobs)
	assert.Nil(t, findJob(jobs, "a/b/missing"))
}

// Synthetic: a folder that cannot be read fails the tree; a shorter tree
// would hide every job and credential store below it.
func TestCompleteJobTreeFailsOnAnUnreadableFolder(t *testing.T) {
	jobs := []jenkinsJobData{{Name: "a", FullName: "a", Class: "com.cloudbees.hudson.plugins.folder.Folder"}}
	refused := errors.New("refused")
	err := completeJobTree(func(string) ([]jenkinsJobData, error) { return nil, refused }, jobs, 0, 0)
	assert.ErrorIs(t, err, refused)
}

// Measured: Jenkins 2.580.3 in Docker, 2026-12-16, testdata/deep-admin.json.
// The job "deep-job" sits fourteen levels down, three below what one tree
// query returns, so it is only seen through the second query.
func TestRecordedDeep_JobsBelowTheQueryDepth(t *testing.T) {
	jobs := recordedJobs(t, recordedRoot(t, newRecordedRuntime(t, "deep-admin.json")))
	assert.Len(t, jobs, 18)

	const last = "d1/d2/d3/d4/d5/d6/d7/d8/d9/d10/d11/d12/d13"
	require.Contains(t, jobs, last)
	require.Contains(t, jobs, last+"/deep-job")
	assert.Equal(t, "hudson.model.FreeStyleProject", jobs[last+"/deep-job"].GetClass().Data)

	multi := jobs["multi"]
	require.NotNil(t, multi)
	assert.Equal(t, "org.jenkinsci.plugins.workflow.multibranch.WorkflowMultiBranchProject", multi.GetClass().Data)
}
