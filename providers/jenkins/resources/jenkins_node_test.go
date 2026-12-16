// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Synthetic: the class and name combinations a node can report; the classes are the two that
// testdata/admin.json shows, the names are chosen to collide.
func TestIsControllerNode(t *testing.T) {
	tests := []struct {
		name        string
		class       string
		displayName string
		want        bool
	}{
		{
			name:        "controller class",
			class:       "hudson.model.Hudson$MasterComputer",
			displayName: "Built-In Node",
			want:        true,
		},
		{
			name:        "controller class under the older internal name",
			class:       "hudson.model.Hudson$MasterComputer",
			displayName: "master",
			want:        true,
		},
		{
			// Regression guard. An agent is free to be named "master". The
			// class is authoritative when present, so a non-controller class
			// wins over the name: otherwise the agent would be reported as
			// the controller and would collide on the controller's cache key,
			// dropping its real data from the node list.
			name:        "agent named master is not the controller",
			class:       "hudson.slaves.SlaveComputer",
			displayName: "master",
			want:        false,
		},
		{
			name:        "agent named Built-In Node is not the controller",
			class:       "hudson.slaves.SlaveComputer",
			displayName: "Built-In Node",
			want:        false,
		},
		{
			name:        "agent with a normal name",
			class:       "hudson.slaves.SlaveComputer",
			displayName: "linux-agent-01",
			want:        false,
		},
		// Fallback: a response that carries no class at all.
		{name: "no class, empty name", class: "", displayName: "", want: true},
		{name: "no class, master", class: "", displayName: "master", want: true},
		{name: "no class, (built-in)", class: "", displayName: "(built-in)", want: true},
		{name: "no class, Built-In Node", class: "", displayName: "Built-In Node", want: true},
		{name: "no class, agent name", class: "", displayName: "linux-agent-01", want: false},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := isControllerNode(tc.class, tc.displayName); got != tc.want {
				t.Errorf("isControllerNode(%q, %q) = %v, want %v", tc.class, tc.displayName, got, tc.want)
			}
		})
	}
}

// Synthetic: the controller under each name a core version gives it, and an agent that borrows one.
func TestNodeDisplayName(t *testing.T) {
	tests := []struct {
		name string
		node jenkinsNodeData
		want string
	}{
		{
			// The controller is surfaced under one name whatever the
			// connected core version calls it internally.
			name: "controller reported as master normalizes",
			node: jenkinsNodeData{Class: "hudson.model.Hudson$MasterComputer", DisplayName: "master"},
			want: builtInNodeDisplayName,
		},
		{
			name: "controller reported with an empty name normalizes",
			node: jenkinsNodeData{Class: "hudson.model.Hudson$MasterComputer", DisplayName: ""},
			want: builtInNodeDisplayName,
		},
		{
			name: "no class and an empty name falls back to the controller",
			node: jenkinsNodeData{DisplayName: builtInNodeName},
			want: builtInNodeDisplayName,
		},
		{
			// An agent's name is never rewritten, whatever it is called.
			name: "agent name is preserved",
			node: jenkinsNodeData{Class: "hudson.slaves.SlaveComputer", DisplayName: "linux-agent-01"},
			want: "linux-agent-01",
		},
		{
			name: "agent named master keeps its own name",
			node: jenkinsNodeData{Class: "hudson.slaves.SlaveComputer", DisplayName: "master"},
			want: "master",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := nodeDisplayName(tc.node); got != tc.want {
				t.Errorf("nodeDisplayName(%+v) = %q, want %q", tc.node, got, tc.want)
			}
		})
	}
}

// Measured: Jenkins 2.580.3 in Docker, testdata/admin.json (the recording carries no date).
func TestRecordedAdmin_Nodes(t *testing.T) {
	root := recordedRoot(t, newRecordedRuntime(t, "admin.json"))
	nodes := root.GetNodes()
	require.NoError(t, nodes.Error)
	require.Len(t, nodes.Data, 3)

	byName := map[string]*mqlJenkinsNode{}
	for _, n := range nodes.Data {
		mn := n.(*mqlJenkinsNode)
		byName[mn.GetName().Data] = mn
	}

	ctrl := byName[builtInNodeDisplayName]
	require.NotNil(t, ctrl)
	assert.True(t, ctrl.GetIsController().Data)
	assert.False(t, ctrl.GetOffline().Data)
	assert.Equal(t, int64(2), ctrl.GetNumExecutors().Data)
	assert.Equal(t, []any{"built-in"}, ctrl.GetLabels().Data)

	// Taken offline on purpose, with a reason.
	agent2 := byName["build agent 2"]
	require.NotNil(t, agent2)
	assert.False(t, agent2.GetIsController().Data)
	assert.True(t, agent2.GetOffline().Data)
	assert.True(t, agent2.GetTemporarilyOffline().Data)
	assert.Equal(t, "maintenance window", agent2.GetOfflineCauseReason().Data)
	assert.Equal(t, []any{"build agent 2", "windows"}, agent2.GetLabels().Data)

	// Never connected: offline, but not temporarily offline.
	agent1 := byName["linux-agent-1"]
	require.NotNil(t, agent1)
	assert.True(t, agent1.GetOffline().Data)
	assert.False(t, agent1.GetTemporarilyOffline().Data)
	assert.Equal(t, int64(3), agent1.GetNumExecutors().Data)
	assert.Equal(t, "Primary Linux agent", agent1.GetDescription().Data)
	assert.Equal(t, []any{"linux-agent-1", "linux", "docker"}, agent1.GetLabels().Data)
}
