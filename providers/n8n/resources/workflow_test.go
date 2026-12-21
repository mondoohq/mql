// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"go.mondoo.com/mql/providers/n8n/connection"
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
