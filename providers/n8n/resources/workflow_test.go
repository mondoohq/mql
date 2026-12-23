// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/n8n/connection"
	"go.mondoo.com/mql/utils/syncx"
)

func TestWorkflowCredentialIDs(t *testing.T) {
	// Synthetic: two nodes sharing a credential; the local instance had one
	// credentialed node.
	ids := workflowCredentialIDs([]connection.Node{
		{Name: "Get issues", CredentialIDs: []string{"jira", "slack"}},
		{Name: "Trigger"},
		{Name: "Post", CredentialIDs: []string{"slack"}},
	})
	assert.Equal(t, []string{"jira", "slack"}, ids)

	assert.Empty(t, workflowCredentialIDs(nil))
}

func TestScheduleRuleArgs(t *testing.T) {
	// Synthetic: midnight on Sunday is a value, and unset settings are null.
	zero := int64(0)
	args := scheduleRuleArgs(connection.ScheduleRule{Unit: "weeks", Hour: &zero, Weekdays: []int64{0, 5}})
	assert.Equal(t, "weeks", args["unit"].Value)
	assert.Equal(t, int64(0), args["hour"].Value)
	assert.Equal(t, []any{int64(0), int64(5)}, args["weekdays"].Value)
	for _, unset := range []string{"interval", "minute", "dayOfMonth", "cronExpression"} {
		assert.Nil(t, args[unset].Value, unset)
	}
	assert.Nil(t, scheduleRuleArgs(connection.ScheduleRule{Unit: "days"})["weekdays"].Value)
}

// Synthetic: a published webhook whose path was edited without publishing. The
// node keeps its ID, so both copies must stay apart in the resource cache.
func TestPublishedNodes(t *testing.T) {
	runtime := &plugin.Runtime{Resources: &syncx.Map[plugin.Resource]{}}
	node := func(typ string, disabled bool) []connection.Node {
		return []connection.Node{{ID: "a", Type: typ, Disabled: disabled}}
	}
	wf, err := newWorkflow(runtime, connection.Workflow{
		ID:             "w1",
		Nodes:          node(connection.NodeTypeWebhook, true),
		PublishedNodes: node(connection.NodeTypeWebhook, false),
	})
	require.NoError(t, err)
	assert.True(t, wf.Nodes.Data[0].(*mqlN8nWorkflowNode).Disabled.Data)
	assert.False(t, wf.PublishedNodes.Data[0].(*mqlN8nWorkflowNode).Disabled.Data)

	wf, err = newWorkflow(runtime, connection.Workflow{ID: "w2", Nodes: node(connection.NodeTypeWebhook, false)})
	require.NoError(t, err)
	assert.True(t, wf.PublishedNodes.IsNull(), "unknown, not empty")

	wf, err = newWorkflow(runtime, connection.Workflow{ID: "w3", PublishedNodes: []connection.Node{}})
	require.NoError(t, err)
	assert.False(t, wf.PublishedNodes.IsNull(), "not published")
	assert.Empty(t, wf.PublishedNodes.Data)
}
