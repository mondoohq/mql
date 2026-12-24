// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"net/http"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Synthetic: shaped after the REST reference. The issues and pull requests
// measured on 2026-12-24 had no artifacts.
func TestIssueAndMergeRequestArtifacts(t *testing.T) {
	runtime := runtimeOr404(t, map[string]githubReply{
		"/api/v3/repos/o/r/issues/8/artifacts": {http.StatusOK, `[{"id":1,"number":1,"type":"plan","name":"Plan","body":"text","description":"d",
			"html_url":"https://github.com/o/r/issues/8","creator":{"id":1,"login":"octocat"},"updated_by_actor":{"id":2,"login":"hubot"},
			"created_at":"2026-12-01T00:00:00Z"}]`},
		"/api/v3/repos/o/r/pulls/9/artifacts": {http.StatusOK, `[{"id":1,"number":1,"type":"review","name":"Review","body":"text",
			"commit_oid":"abc","creator":{"id":3,"login":"monalisa"}},{"id":2,"number":2,"type":"review","name":"No actor","body":""}]`},
	})

	issue := &mqlGithubIssue{MqlRuntime: runtime, Number: setValue(int64(8))}
	issue.cacheOwner, issue.cacheRepo = "o", "r"
	artifacts := issue.GetArtifacts()
	require.NoError(t, artifacts.Error)
	require.Len(t, artifacts.Data, 1)
	onIssue := artifacts.Data[0].(*mqlGithubIssueArtifact)
	assert.Equal(t, "plan", onIssue.Type.Data)
	assert.Equal(t, "octocat", onIssue.GetCreatedBy().Data.Login.Data)
	assert.Equal(t, "hubot", onIssue.GetUpdatedBy().Data.Login.Data)
	assert.True(t, onIssue.UpdatedAt.IsNull())

	pr := &mqlGithubMergeRequest{MqlRuntime: runtime, Number: setValue(int64(9)), RepoOwnerLogin: setValue("o"), RepoName: setValue("r")}
	artifacts = pr.GetArtifacts()
	require.NoError(t, artifacts.Error)
	require.Len(t, artifacts.Data, 2)
	onPull := artifacts.Data[0].(*mqlGithubMergeRequestArtifact)
	assert.Equal(t, "abc", onPull.CommitSha.Data)
	assert.Equal(t, "monalisa", onPull.GetCreatedBy().Data.Login.Data)
	assert.True(t, onPull.GetUpdatedBy().IsNull())
	noActor := artifacts.Data[1].(*mqlGithubMergeRequestArtifact)
	assert.True(t, noActor.CommitSha.IsNull())
	assert.True(t, noActor.GetCreatedBy().IsNull())
}
