// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"encoding/json"
	"testing"
	"time"

	"github.com/auth0/go-auth0/v3/management"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestAgentArgs(t *testing.T) {
	// Synthetic: an agent with every field set; no target showed this.
	var full management.AgentResponseContent
	require.NoError(t, json.Unmarshal([]byte(`{
		"agent_id": "agt_1",
		"name": "support-bot",
		"external_agent_id": "ext-7",
		"metadata": {"team": "support", "tier": 2},
		"created_at": "2026-11-01T10:00:00.000Z",
		"updated_at": "2026-11-02T11:00:00.000Z"
	}`), &full))
	args := agentArgs(&full)
	assert.Equal(t, "agt_1", args["id"].Value)
	assert.Equal(t, "support-bot", args["name"].Value)
	assert.Equal(t, "ext-7", args["externalAgentId"].Value)
	assert.Equal(t, map[string]any{"team": "support", "tier": float64(2)}, args["metadata"].Value)
	created := args["createdAt"].Value.(*time.Time)
	assert.True(t, created.Equal(time.Date(2026, 11, 1, 10, 0, 0, 0, time.UTC)))
	updated := args["updatedAt"].Value.(*time.Time)
	assert.True(t, updated.Equal(time.Date(2026, 11, 2, 11, 0, 0, 0, time.UTC)))

	// Synthetic: no metadata, no external ID, and no timestamps; each reads null,
	// not an empty dict, "" or year 1.
	var bare management.AgentResponseContent
	require.NoError(t, json.Unmarshal([]byte(`{"agent_id": "agt_2", "name": "bare"}`), &bare))
	args = agentArgs(&bare)
	assert.Equal(t, "agt_2", args["id"].Value)
	assert.Nil(t, args["metadata"].Value)
	assert.Nil(t, args["externalAgentId"].Value)
	assert.Nil(t, args["createdAt"].Value)
	assert.Nil(t, args["updatedAt"].Value)
}
