// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers/n8n/connection"
)

func TestFindProject(t *testing.T) {
	// Synthetic: a project the list does not hold is an error, not a project
	// with empty fields.
	projects := []connection.Project{{ID: "p1", Name: "one"}, {ID: "p2", Name: "two"}}
	p, err := findProject(projects, "p2")
	require.NoError(t, err)
	assert.Equal(t, "two", p.Name)

	_, err = findProject(projects, "p3")
	assert.ErrorIs(t, err, llx.ErrNotFound)
}

func TestOwnedWorkflows(t *testing.T) {
	// Synthetic: two projects with one and two workflows.
	owned := func(projectID string) *mqlN8nWorkflow {
		return &mqlN8nWorkflow{mqlN8nWorkflowInternal: mqlN8nWorkflowInternal{projectID: projectID}}
	}
	a, b, c := owned("p1"), owned("p2"), owned("p1")
	assert.Equal(t, []any{a, c}, ownedWorkflows([]any{a, b, c}, "p1"))
	assert.Empty(t, ownedWorkflows([]any{a, b, c}, "p3"))
}
