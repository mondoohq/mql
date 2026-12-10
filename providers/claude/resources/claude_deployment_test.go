// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"context"
	"net/http"
	"testing"
	"time"

	"github.com/anthropics/anthropic-sdk-go/v2"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestDeploymentArgsScheduledAndPaused(t *testing.T) {
	// Synthetic: shaped like the deployment object in the Managed Agents
	// Deployments API reference; no live deployment was read.
	d := decodeAPI[anthropic.BetaManagedAgentsDeployment](t, `{
		"id": "depl_01",
		"type": "deployment",
		"name": "nightly triage",
		"description": "triages new issues",
		"agent": {"type": "agent", "id": "agent_01", "version": 7},
		"environment_id": "env_01",
		"vault_ids": ["vlt_01"],
		"metadata": {"team": "core"},
		"initial_events": [{"type": "user.message", "content": [{"type": "text", "text": "secret prompt"}]}],
		"resources": [],
		"schedule": {
			"type": "cron",
			"expression": "0 9 * * 1-5",
			"timezone": "Europe/Berlin",
			"last_run_at": "2026-11-30T08:00:03Z",
			"upcoming_runs_at": ["2026-12-04T08:00:00Z", "2026-12-07T08:00:00Z"]
		},
		"status": "paused",
		"paused_reason": {"type": "error", "error": {"type": "vault_not_found_error", "message": "vault gone"}},
		"budget": {"type": "limit", "max_list_cost": {"amount": "2500", "currency": "USD"}},
		"async_tools": {"type": "disabled"},
		"created_at": "2026-11-01T00:00:00Z",
		"updated_at": "2026-11-02T00:00:00Z",
		"archived_at": null
	}`)
	args, err := deploymentArgs(d)
	require.NoError(t, err)

	assert.Equal(t, "depl_01", args["id"].Value)
	assert.Equal(t, int64(7), args["agentVersion"].Value)
	assert.Equal(t, "0 9 * * 1-5", args["cronExpression"].Value)
	assert.Equal(t, "Europe/Berlin", args["timezone"].Value)
	assert.Equal(t, time.Date(2026, 11, 30, 8, 0, 3, 0, time.UTC), args["lastRunAt"].Value.(*time.Time).UTC())
	upcoming := args["upcomingRunsAt"].Value.([]any)
	require.Len(t, upcoming, 2)
	assert.Equal(t, time.Date(2026, 12, 4, 8, 0, 0, 0, time.UTC), upcoming[0].(*time.Time).UTC())
	assert.Equal(t, time.Date(2026, 12, 7, 8, 0, 0, 0, time.UTC), upcoming[1].(*time.Time).UTC())
	assert.Equal(t, "paused", args["status"].Value)
	assert.Equal(t, "error", args["pausedReason"].Value)
	assert.Equal(t, "vault_not_found_error", args["pausedErrorType"].Value)
	// An explicit disabled setting is false, not null.
	assert.Equal(t, false, args["asyncTools"].Value)
	assert.Equal(t, int64(2500), args["budgetAmount"].Value)
	assert.Equal(t, "USD", args["budgetCurrency"].Value)
	assert.Equal(t, map[string]any{"team": "core"}, args["metadata"].Value)
	assert.Nil(t, args["archivedAt"].Value)

	// The initial events are session content and never become a field.
	_, hasEvents := args["initialEvents"]
	assert.False(t, hasEvents)
}

func TestDeploymentArgsOnDemandActive(t *testing.T) {
	// Synthetic: a deployment without a schedule, pause reason or budget.
	d := decodeAPI[anthropic.BetaManagedAgentsDeployment](t, `{
		"id": "depl_02",
		"name": "on demand",
		"agent": {"id": "agent_01", "version": 1},
		"environment_id": "env_01",
		"vault_ids": [],
		"metadata": {},
		"schedule": null,
		"status": "active",
		"paused_reason": null,
		"created_at": "2026-11-01T00:00:00Z",
		"updated_at": "2026-11-01T00:00:00Z",
		"archived_at": "2026-11-03T00:00:00Z"
	}`)
	args, err := deploymentArgs(d)
	require.NoError(t, err)

	assert.Nil(t, args["cronExpression"].Value)
	assert.Nil(t, args["timezone"].Value)
	assert.Nil(t, args["lastRunAt"].Value)
	assert.Empty(t, args["upcomingRunsAt"].Value)
	assert.Nil(t, args["pausedReason"].Value)
	assert.Nil(t, args["pausedErrorType"].Value)
	assert.Nil(t, args["budgetAmount"].Value)
	assert.Nil(t, args["budgetCurrency"].Value)
	assert.Nil(t, args["asyncTools"].Value)
	assert.Equal(t, time.Date(2026, 11, 3, 0, 0, 0, 0, time.UTC), args["archivedAt"].Value.(*time.Time).UTC())
}

func TestDeploymentArgsManualPauseHasNoErrorType(t *testing.T) {
	// Synthetic: paused by hand.
	d := decodeAPI[anthropic.BetaManagedAgentsDeployment](t, `{
		"id": "depl_03", "agent": {"id": "agent_01", "version": 1},
		"status": "paused", "paused_reason": {"type": "manual"}
	}`)
	args, err := deploymentArgs(d)
	require.NoError(t, err)
	assert.Equal(t, "manual", args["pausedReason"].Value)
	assert.Nil(t, args["pausedErrorType"].Value)
}

func TestDeploymentArgsMalformedBudget(t *testing.T) {
	// Synthetic: a budget amount that is not an integer string.
	d := decodeAPI[anthropic.BetaManagedAgentsDeployment](t, `{
		"id": "depl_04", "agent": {"id": "agent_01", "version": 1}, "status": "active",
		"budget": {"type": "limit", "max_list_cost": {"amount": "25.00", "currency": "USD"}}
	}`)
	_, err := deploymentArgs(d)
	assert.Error(t, err)
}

func TestDeploymentRunArgs(t *testing.T) {
	// Synthetic: a scheduled run that created a session.
	ok := decodeAPI[anthropic.BetaManagedAgentsDeploymentRun](t, `{
		"id": "drun_01", "type": "deployment_run", "deployment_id": "depl_01",
		"agent": {"id": "agent_01", "version": 7},
		"session_id": "sesn_01", "error": null,
		"trigger_context": {"type": "schedule", "scheduled_at": "2026-12-01T08:00:00Z"},
		"created_at": "2026-12-01T08:00:04Z"
	}`)
	args := deploymentRunArgs(ok)
	assert.Equal(t, "drun_01", args["id"].Value)
	assert.Equal(t, "schedule", args["triggerType"].Value)
	assert.Nil(t, args["errorType"].Value)
	assert.Equal(t, int64(7), args["agentVersion"].Value)

	// Synthetic: a manual run that failed to create a session.
	failed := decodeAPI[anthropic.BetaManagedAgentsDeploymentRun](t, `{
		"id": "drun_02", "deployment_id": "depl_01",
		"agent": {"id": "agent_01", "version": 7},
		"session_id": null,
		"error": {"type": "session_rate_limited_error", "message": "slow down"},
		"trigger_context": {"type": "manual"},
		"created_at": "2026-12-01T09:00:00Z"
	}`)
	args = deploymentRunArgs(failed)
	assert.Equal(t, "manual", args["triggerType"].Value)
	assert.Equal(t, "session_rate_limited_error", args["errorType"].Value)
	assert.Empty(t, failed.SessionID)
}

func TestDeploymentRunListFiltersByDeployment(t *testing.T) {
	// Synthetic: two pages of runs; the request must name the deployment.
	client := testAdminClient(t, func(w http.ResponseWriter, r *http.Request) {
		assert.Equal(t, "/v1/deployment_runs", r.URL.Path)
		assert.Equal(t, "depl_01", r.URL.Query().Get("deployment_id"))
		w.Header().Set("Content-Type", "application/json")
		if r.URL.Query().Get("page") == "" {
			_, _ = w.Write([]byte(`{"data":[{"id":"drun_1"}],"next_page":"p2"}`))
			return
		}
		_, _ = w.Write([]byte(`{"data":[{"id":"drun_2"}],"next_page":null}`))
	})
	runs, err := collectCursorPages(client.Beta.DeploymentRuns.List(context.Background(),
		anthropic.BetaDeploymentRunListParams{Limit: anthropic.Int(100), DeploymentID: anthropic.String("depl_01")}))
	require.NoError(t, err)
	require.Len(t, runs, 2)
	assert.Equal(t, "drun_2", runs[1].ID)
}
