// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"testing"

	"github.com/anthropics/anthropic-sdk-go/v2"
	"github.com/stretchr/testify/assert"
)

func TestSkillVersionArgs(t *testing.T) {
	// Synthetic: shaped like the skill version object in the Skills API
	// reference.
	v := decodeAPI[anthropic.BetaSkillVersion](t, `{
		"id": "1759178010641129", "skill_id": "skill_01", "type": "skill_version",
		"name": "pdf-forms", "description": "Fill PDF forms",
		"created_at": "2026-10-01T00:00:00Z"
	}`)
	args := skillVersionArgs(v)
	assert.Equal(t, "skill_01/1759178010641129", args["__id"].Value)
	assert.Equal(t, "1759178010641129", args["id"].Value)
	assert.Equal(t, "pdf-forms", args["name"].Value)
	assert.Equal(t, "Fill PDF forms", args["description"].Value)
}

func TestAgentVersionArgs(t *testing.T) {
	// Synthetic: two versions of one agent, the older with an AWS role.
	v1 := decodeAPI[anthropic.BetaManagedAgentsAgent](t, `{
		"id": "agent_01", "version": 1, "name": "triage", "system": "be terse",
		"model": {"id": "claude-opus-5-5"},
		"mcp_servers": [{"type": "url", "name": "jira", "url": "https://mcp.example.com/jira"}],
		"execution_identity": {"type": "aws_role", "role_arn": "arn:aws:iam::000000000000:role/agent"},
		"created_at": "2026-10-01T00:00:00Z", "updated_at": "2026-10-01T00:00:00Z", "archived_at": null
	}`)
	v2 := decodeAPI[anthropic.BetaManagedAgentsAgent](t, `{
		"id": "agent_01", "version": 2, "name": "triage", "model": {"id": "claude-opus-5-5"},
		"mcp_servers": [], "execution_identity": null
	}`)

	a1, a2 := agentVersionArgs(v1), agentVersionArgs(v2)
	assert.NotEqual(t, a1["__id"].Value, a2["__id"].Value)
	assert.Equal(t, int64(1), a1["version"].Value)
	assert.Equal(t, "claude-opus-5-5", a1["model"].Value)
	assert.Equal(t, "be terse", a1["system"].Value)
	assert.Equal(t, map[string]any{"jira": "https://mcp.example.com/jira"}, a1["mcpServers"].Value)
	assert.Equal(t, "aws_role", a1["executionIdentityType"].Value)
	assert.Equal(t, "arn:aws:iam::000000000000:role/agent", a1["executionRoleArn"].Value)
	assert.Nil(t, a1["archivedAt"].Value)

	assert.Nil(t, a2["executionIdentityType"].Value)
	assert.Nil(t, a2["executionRoleArn"].Value)
	assert.Equal(t, map[string]any{}, a2["mcpServers"].Value)
}
