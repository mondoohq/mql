// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/google/go-github/v94/github"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/llx"
)

func TestGetLastScheduledRun(t *testing.T) {
	get := func(t *testing.T, status int, body string) (*github.WorkflowRun, error) {
		t.Helper()
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			assert.True(t, strings.HasSuffix(r.URL.Path, "/repos/acme/app/actions/workflows/7/runs"), r.URL.Path)
			assert.Equal(t, "schedule", r.URL.Query().Get("event"))
			assert.Equal(t, "1", r.URL.Query().Get("per_page"))
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(status)
			_, _ = w.Write([]byte(body))
		}))
		t.Cleanup(srv.Close)
		return getLastScheduledRun(context.Background(), newTestGithubClient(t, srv), "acme", "app", 7)
	}

	// Synthetic: a scheduled run someone else re-ran, shaped after the REST
	// reference.
	run, err := get(t, http.StatusOK, `{"total_count":3,"workflow_runs":[{
		"id": 42, "event": "schedule", "run_attempt": 2, "status": "completed", "conclusion": "failure",
		"created_at": "2026-10-01T09:30:00Z", "run_started_at": "2026-10-01T10:30:00Z",
		"actor": {"login": "octocat", "id": 1}, "triggering_actor": {"login": "hubot", "id": 2}
	}]}`)
	require.NoError(t, err)
	require.NotNil(t, run)
	assert.Equal(t, "octocat", run.Actor.GetLogin())
	assert.Equal(t, "hubot", run.TriggeringActor.GetLogin())
	args := workflowRunArgs(run)
	assert.Equal(t, "github.workflow.run/42", args["__id"].Value)
	assert.Equal(t, int64(42), args["id"].Value)
	assert.Equal(t, int64(2), args["attempt"].Value)
	assert.Equal(t, "completed", args["status"].Value)
	assert.Equal(t, "failure", args["conclusion"].Value)
	assert.Equal(t, time.Date(2026, 10, 1, 9, 30, 0, 0, time.UTC), args["createdAt"].Value.(*time.Time).UTC())
	assert.Equal(t, time.Date(2026, 10, 1, 10, 30, 0, 0, time.UTC), args["startedAt"].Value.(*time.Time).UTC())

	// Synthetic: a run still in progress has no conclusion.
	args = workflowRunArgs(&github.WorkflowRun{ID: new(int64(1)), Status: new("in_progress")})
	assert.Nil(t, args["conclusion"].Value)
	assert.Nil(t, args["startedAt"].Value)

	// Synthetic: a workflow that never ran on a schedule.
	run, err = get(t, http.StatusOK, `{"total_count":0,"workflow_runs":[]}`)
	require.NoError(t, err)
	assert.Nil(t, run)

	// Synthetic: a refused read is an error, not "never ran".
	_, err = get(t, http.StatusForbidden, `{"message":"Resource not accessible by personal access token"}`)
	assert.ErrorIs(t, err, llx.ErrForbidden)
	_, err = get(t, http.StatusNotFound, `{"message":"Not Found"}`)
	assert.ErrorIs(t, err, llx.ErrNotFound)
}
