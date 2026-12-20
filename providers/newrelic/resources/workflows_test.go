// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"context"
	"encoding/json"
	"fmt"
	"testing"

	"github.com/newrelic/newrelic-client-go/v2/pkg/workflows"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Synthetic: from https://docs.newrelic.com/docs/apis/nerdgraph/examples/nerdgraph-api-workflows/
// and the AiWorkflowsWorkflow type in newrelic-client-go v2.93.1; no live
// account showed this.
const workflowFixture = `{
  "id": "6f8c2a5e-0000-4000-8000-000000000001",
  "guid": "MXxBSU9QU3xXT1JLRkxPV3w2ZjhjMmE1ZQ",
  "name": "Critical to on-call",
  "accountId": 1234567,
  "workflowEnabled": true,
  "destinationsEnabled": true,
  "enrichmentsEnabled": false,
  "mutingRulesHandling": "DONT_NOTIFY_FULLY_MUTED_ISSUES",
  "issuesFilter": {
    "id": "f1", "name": "critical", "type": "FILTER", "accountId": 1234567,
    "predicates": [{"attribute": "priority", "operator": "EQUAL", "values": ["CRITICAL"]}]
  },
  "destinationConfigurations": [
    {"channelId": "c1", "name": "pager", "type": "PAGERDUTY_SERVICE_INTEGRATION",
     "notificationTriggers": ["ACTIVATED", "CLOSED"], "updateOriginalMessage": false},
    {"channelId": "c2", "name": "mail", "type": "EMAIL", "notificationTriggers": ["ACTIVATED"]}
  ],
  "enrichments": [
    {"id": "e1", "name": "error count", "type": "NRQL",
     "configurations": [{"query": "SELECT count(*) FROM TransactionError"}]}
  ],
  "createdAt": "2024-05-01T10:00:00.000Z",
  "updatedAt": "2024-05-02T10:00:00.000Z",
  "lastRun": null
}`

// Synthetic: the workflowFixture payload; no live account showed this.
func TestWorkflowDecode(t *testing.T) {
	var wf apiWorkflow
	require.NoError(t, json.Unmarshal([]byte(workflowFixture), &wf))

	assert.True(t, wf.WorkflowEnabled)
	assert.False(t, wf.EnrichmentsEnabled)
	assert.Equal(t, "DONT_NOTIFY_FULLY_MUTED_ISSUES", wf.MutingRulesHandling)
	require.NotNil(t, wf.IssuesFilter)
	require.Len(t, wf.IssuesFilter.Predicates, 1)
	assert.Equal(t, []string{"CRITICAL"}, wf.IssuesFilter.Predicates[0].Values)
	require.Len(t, wf.DestinationConfigurations, 2)
	assert.Equal(t, "c1", wf.DestinationConfigurations[0].ChannelId)
	require.Len(t, wf.Enrichments, 1)
	assert.Equal(t, "SELECT count(*) FROM TransactionError", wf.Enrichments[0].Configurations[0].Query)
	require.NotNil(t, wf.CreatedAt.Time())
	assert.Nil(t, wf.LastRun.Time(), "a workflow that never ran has no last run, not the epoch")
}

func TestWorkflowIssuesFilterDict(t *testing.T) {
	t.Run("no filter matches everything", func(t *testing.T) {
		// Synthetic: a workflow without an issues filter; no live account showed this.
		d := workflowIssuesFilterDict(nil)
		assert.Equal(t, []any{}, d["predicates"])
	})

	t.Run("predicates", func(t *testing.T) {
		var wf apiWorkflow
		require.NoError(t, json.Unmarshal([]byte(workflowFixture), &wf))
		d := workflowIssuesFilterDict(wf.IssuesFilter)
		assert.Equal(t, "critical", d["name"])
		assert.Equal(t, "FILTER", d["type"])
		assert.Equal(t, []any{map[string]any{
			"attribute": "priority",
			"operator":  "EQUAL",
			"values":    []any{"CRITICAL"},
		}}, d["predicates"])
	})
}

// Synthetic: the workflowFixture destinations; no live account showed this.
func TestWorkflowDestinationsDict(t *testing.T) {
	var wf apiWorkflow
	require.NoError(t, json.Unmarshal([]byte(workflowFixture), &wf))
	got := workflowDestinationsDict(wf.DestinationConfigurations)
	require.Len(t, got, 2)

	first := got[0].(map[string]any)
	assert.Equal(t, []any{"ACTIVATED", "CLOSED"}, first["notificationTriggers"])
	assert.Equal(t, false, first["updateOriginalMessage"], "an explicit false is kept")

	second := got[1].(map[string]any)
	assert.Nil(t, second["updateOriginalMessage"], "an absent value stays null, not false")
}

// Synthetic: the workflowFixture enrichments; no live account showed this.
func TestWorkflowEnrichmentsDict(t *testing.T) {
	got := workflowEnrichmentsDict([]apiWorkflowEnrichment{{
		Name: "empty", Type: "NRQL",
		Configurations: []struct {
			Query string `json:"query"`
		}{{Query: ""}, {Query: "SELECT 1"}},
	}})
	require.Len(t, got, 1)
	assert.Equal(t, []any{"SELECT 1"}, got[0].(map[string]any)["queries"])
}

func workflowsPage(next string, ids ...string) string {
	entities := ""
	for i, id := range ids {
		if i > 0 {
			entities += ","
		}
		entities += fmt.Sprintf(`{"id":%q,"name":"wf-%s","workflowEnabled":true}`, id, id)
	}
	return fmt.Sprintf(`{"data":{"actor":{"account":{"aiWorkflows":{"workflows":{"nextCursor":%q,"totalCount":3,"entities":[%s]}}}}}}`, next, entities)
}

// Synthetic: two workflow pages; no live account showed this.
func TestFetchWorkflowsWalksPages(t *testing.T) {
	client, script := newScriptedClient(t, workflowsPage("c1", "w1", "w2"), workflowsPage("", "w3"))

	got, err := fetchWorkflows(context.Background(), client, 1234567)
	require.NoError(t, err)
	require.Len(t, got, 3)
	assert.Equal(t, "w3", got[2].ID)
	require.Len(t, script.requests, 2)
	assert.NotContains(t, script.requests[0], "cursor")
	assert.Equal(t, "c1", script.requests[1]["cursor"])
	assert.Equal(t, float64(1234567), script.requests[1]["accountId"])
}

// Synthetic: a workflow page repeating its cursor; no live account showed this.
func TestFetchWorkflowsStuckCursorFails(t *testing.T) {
	client, _ := newScriptedClient(t, workflowsPage("same", "w1"), workflowsPage("same", "w1"))
	_, err := fetchWorkflows(context.Background(), client, 1)
	require.Error(t, err)
}

// The SDK filter type is reused as is, so its tags are pinned here: a renamed
// predicate field would read as a workflow that matches every issue.
//
// Synthetic: filter types from the SDK enum; no live account showed this.
func TestWorkflowFilterTypeTags(t *testing.T) {
	var f workflows.AiWorkflowsFilter
	require.NoError(t, json.Unmarshal([]byte(`{"name":"n","type":"VIEW","predicates":[{"attribute":"a","operator":"IS","values":["v"]}]}`), &f))
	assert.Equal(t, "VIEW", string(f.Type))
	assert.Equal(t, "IS", string(f.Predicates[0].Operator))
}

// Synthetic: workflow and channel shapes from
// https://docs.newrelic.com/docs/apis/nerdgraph/examples/nerdgraph-api-workflows/;
// no live account showed this.
func TestWorkflowResourceResolvesChannels(t *testing.T) {
	runtime := newRoutedRuntime(t, 1234567, map[string]string{
		"aiWorkflows": `{"data":{"actor":{"account":{"aiWorkflows":{"workflows":{"nextCursor":null,"entities":[` + workflowFixture + `]}}}}}}`,
		"channels(": `{"data":{"actor":{"account":{"aiNotifications":{"channels":{"nextCursor":null,"entities":[
			{"id":"c1","name":"pager","type":"PAGERDUTY_SERVICE_INTEGRATION","product":"IINT","active":true,"status":"DEFAULT","destinationId":"d1","accountId":1234567}]}}}}}}`,
		"accounts": accountsRoute(1234567),
	})
	root := &mqlNewrelic{MqlRuntime: runtime}

	list, err := root.workflows()
	require.NoError(t, err)
	require.Len(t, list, 1)
	wf := list[0].(*mqlNewrelicWorkflow)
	assert.True(t, wf.Enabled.Data)
	assert.Equal(t, "DONT_NOTIFY_FULLY_MUTED_ISSUES", wf.MutingRulesHandling.Data)
	assert.Nil(t, wf.LastRunAt.Data)
	require.Len(t, wf.Destinations.Data, 2)

	channels, err := wf.channels()
	require.NoError(t, err)
	// c2 is not in the channel list, so it is left out rather than reported
	// as an empty resource.
	require.Len(t, channels, 1)
	assert.Equal(t, "pager", channels[0].(*mqlNewrelicNotificationChannel).Name.Data)

	account, err := wf.account()
	require.NoError(t, err)
	assert.Equal(t, int64(1234567), account.Id.Data)
}
