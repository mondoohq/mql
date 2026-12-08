// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
)

func testWorkflow(name string) *mqlMistralWorkflow {
	return &mqlMistralWorkflow{Name: plugin.TValue[string]{Data: name, State: plugin.StateIsSet}}
}

func testSchedule(id, workflowName, deploymentName string) *mqlMistralWorkflowSchedule {
	s := &mqlMistralWorkflowSchedule{Id: plugin.TValue[string]{Data: id, State: plugin.StateIsSet}}
	s.workflowName = workflowName
	s.deploymentName = deploymentName
	return s
}

// Synthetic: schedules naming workflows and deployments; no live account was checked.
func TestFindByName(t *testing.T) {
	list := []any{testWorkflow("a"), testWorkflow("b"), llx.StringData("not a workflow")}
	nameOf := func(w *mqlMistralWorkflow) string { return w.Name.Data }

	got, ok := findByName(list, "b", nameOf)
	assert.True(t, ok)
	assert.Equal(t, "b", got.Name.Data)

	_, ok = findByName(list, "missing", nameOf)
	assert.False(t, ok)

	_, ok = findByName([]any{testWorkflow("")}, "", nameOf)
	assert.False(t, ok, "an empty name must not match a resource with an empty name")
}

// Synthetic: schedules split across two workflows and one deployment.
func TestFilterByName(t *testing.T) {
	s1 := testSchedule("s1", "nightly", "prod")
	s2 := testSchedule("s2", "weekly", "")
	s3 := testSchedule("s3", "nightly", "")
	list := []any{s1, s2, s3}

	assert.Equal(t, []any{s1, s3}, filterByName(list, "nightly", scheduleWorkflowName))
	assert.Equal(t, []any{s1}, filterByName(list, "prod", scheduleDeploymentName))
	assert.Empty(t, filterByName(list, "", scheduleDeploymentName),
		"schedules with no deployment must not attach to a deployment with an empty name")
	assert.NotNil(t, filterByName(list, "none", scheduleWorkflowName))
}
