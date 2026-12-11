// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"testing"

	"github.com/openai/openai-go/v4"
	"github.com/stretchr/testify/assert"
)

// No account with access to the beta Agents API was available, so every
// fixture below is Synthetic: built from the JSON tags and field documentation
// of openai-go v3.109.0 and v4.6.0 (betaagent.go, betaagentenvironment.go), not captured
// from a live response.

// Synthetic: a session at its spend limit in an OpenAI-hosted environment.
func TestAgentSessionArgsBudgetReached(t *testing.T) {
	s := decodeJSON[openai.AgentSession](t, `{
		"id": "sess_0001",
		"object": "agent.session",
		"agent": {"id": "agent_0001", "name": "triage", "model": "gpt-5", "instructions": "secret instructions"},
		"created_at": 1764720000,
		"last_active_at": 1764723600,
		"environment": {"type": "openai_hosted", "id": "env_0001"},
		"error": null,
		"metadata": {"ticket": "T-1"},
		"required_actions": [],
		"spend_control": {"limit": 500, "consumed": 500},
		"status": "budget_reached",
		"usage": {
			"input_tokens": 1200,
			"input_tokens_details": {"cached_tokens": 200},
			"output_tokens": 300,
			"output_tokens_details": {"reasoning_tokens": 120},
			"total_tokens": 1500
		},
		"vault_ids": ["vault_0001", "vault_0002"],
		"access_programs": {"cyber": "daybreak_blue"},
		"review": "auto_review"
	}`)

	args, refs := agentSessionArgs(s)
	assert.Equal(t, "sess_0001", args["__id"].Value)
	assert.Equal(t, "triage", args["agentName"].Value)
	assert.Equal(t, "gpt-5", args["model"].Value)
	assert.Equal(t, "budget_reached", args["status"].Value)
	assert.Equal(t, "auto_review", args["review"].Value)
	assert.Equal(t, int64(500), args["spendControlLimit"].Value)
	assert.Equal(t, int64(500), args["spendControlConsumed"].Value)
	assert.Equal(t, "daybreak_blue", args["accessProgramCyber"].Value)
	assert.Equal(t, int64(1200), args["inputTokens"].Value)
	assert.Equal(t, int64(200), args["cachedInputTokens"].Value)
	assert.Equal(t, int64(300), args["outputTokens"].Value)
	assert.Equal(t, int64(120), args["reasoningOutputTokens"].Value)
	assert.Equal(t, int64(1500), args["totalTokens"].Value)
	assert.Equal(t, "openai_hosted", args["environmentType"].Value)
	assert.Equal(t, map[string]any{"ticket": "T-1"}, args["metadata"].Value)
	assert.Equal(t, int64(1764723600), timeValue(t, args, "lastActiveAt").Unix())
	assertNullFields(t, args, "error")
	assertAbsent(t, args, "secret instructions")

	assert.Equal(t, "agent_0001", refs.agentID)
	assert.Equal(t, []string{"vault_0001", "vault_0002"}, refs.vaultIDs)
	assert.Equal(t, "env_0001", refs.environmentID)
}

// Synthetic: an unlimited session with no usage figure, no review and a
// self-hosted environment.
func TestAgentSessionArgsUnlimitedWithoutUsage(t *testing.T) {
	s := decodeJSON[openai.AgentSession](t, `{
		"id": "sess_0002",
		"agent": {"id": "agent_0002", "name": null, "model": "gpt-5"},
		"created_at": 1764720000,
		"last_active_at": 1764720000,
		"environment": {"type": "self_hosted", "id": "env_selfhosted"},
		"error": "sandbox failed to start",
		"metadata": {},
		"required_actions": [],
		"spend_control": {"limit": null, "consumed": null},
		"status": "failed",
		"usage": null,
		"vault_ids": []
	}`)

	args, refs := agentSessionArgs(s)
	assert.Equal(t, "failed", args["status"].Value)
	assert.Equal(t, "sandbox failed to start", args["error"].Value)
	// the API documents an omitted review as none
	assert.Equal(t, "none", args["review"].Value)
	// a null limit is an unlimited session and a null usage an unknown one;
	// 0 would claim a limit of zero cents and a session that used nothing
	assertNullFields(t, args, "spendControlLimit", "spendControlConsumed", "inputTokens",
		"cachedInputTokens", "outputTokens", "reasoningOutputTokens", "totalTokens",
		"agentName", "accessProgramCyber")
	// only OpenAI-hosted environments are listed, so there is nothing to resolve
	assert.Empty(t, refs.environmentID)
}

// openai.agentEnvironment

// Synthetic: an OpenAI-hosted environment with one plugin.
func TestAgentEnvironmentArgs(t *testing.T) {
	e := decodeJSON[openai.EnvironmentInfo](t, `{
		"id": "env_0001",
		"object": "agent.environment",
		"type": "openai_hosted",
		"status": "suspended",
		"plugins": [{"type": "inline", "name": "linter", "description": "Runs the linter"}],
		"skills": [],
		"files": []
	}`)

	args := agentEnvironmentArgs(e)
	assert.Equal(t, "env_0001", args["__id"].Value)
	assert.Equal(t, "openai_hosted", args["type"].Value)
	assert.Equal(t, "suspended", args["status"].Value)
	assert.Equal(t, map[string]any{"linter": "Runs the linter"}, args["plugins"].Value)
}

// Synthetic: an active subagent with a usage subtotal, and a closed one the
// API has no subtotal for.
func TestSubagentArgs(t *testing.T) {
	s := decodeJSON[openai.Subagent](t, `{
		"object": "agent.session.subagent",
		"id": "sub_1",
		"session_id": "sess_1",
		"parent_agent_id": "agent_0001",
		"name": "researcher",
		"status": "active",
		"opened_at": 1764720000,
		"closed_at": null,
		"instructions": [{"type": "input_text", "text": "sentinel-subagent-task"}],
		"usage": {
			"input_tokens": 1200,
			"input_tokens_details": {"cached_tokens": 200},
			"output_tokens": 300,
			"output_tokens_details": {"reasoning_tokens": 120},
			"total_tokens": 1500
		}
	}`)
	args := subagentArgs("sess_1", s)
	assert.Equal(t, "sess_1/subagent/sub_1", args["__id"].Value)
	assert.Equal(t, "sub_1", args["id"].Value)
	assert.Equal(t, "researcher", args["name"].Value)
	assert.Equal(t, "active", args["status"].Value)
	assert.Equal(t, int64(1764720000), timeValue(t, args, "openedAt").Unix())
	assert.Equal(t, int64(1200), args["inputTokens"].Value)
	assert.Equal(t, int64(200), args["cachedInputTokens"].Value)
	assert.Equal(t, int64(300), args["outputTokens"].Value)
	assert.Equal(t, int64(120), args["reasoningOutputTokens"].Value)
	assert.Equal(t, int64(1500), args["totalTokens"].Value)
	assertNullFields(t, args, "closedAt")
	assertAbsent(t, args, "sentinel-subagent-task")

	closed := subagentArgs("sess_1", decodeJSON[openai.Subagent](t, `{
		"id": "sub_2", "parent_agent_id": "agent_0001", "name": null, "status": "closed",
		"opened_at": 1764720000, "closed_at": 1764723600, "usage": null
	}`))
	assert.Equal(t, int64(1764723600), timeValue(t, closed, "closedAt").Unix())
	assertNullFields(t, closed, "name", "inputTokens", "cachedInputTokens", "outputTokens",
		"reasoningOutputTokens", "totalTokens")
}
