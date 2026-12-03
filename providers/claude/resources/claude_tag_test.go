// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"context"
	"net/http"
	"testing"

	"github.com/anthropics/anthropic-sdk-go/v2"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestSlackWorkspaceArgs(t *testing.T) {
	// Synthetic: shaped like the slack_workspace object read with
	// include_inherited in the Claude Tag API reference.
	w := decodeAPI[anthropic.BetaClaudeTagSlackWorkspace](t, `{
		"id": "slws_01", "type": "slack_workspace",
		"slack": {"workspace_id": "T0123ABCD"},
		"settings": {
			"enabled": true, "model": "claude-opus-5-5", "environment_id": "env_01",
			"guest_policy": {"type": "channel_only"}, "instructions": "Answer in English.",
			"reply_mode": null
		},
		"created_at": "2026-11-01T00:00:00Z", "updated_at": "2026-11-02T00:00:00Z"
	}`)
	args := slackWorkspaceArgs(w)
	assert.Equal(t, "T0123ABCD", args["slackWorkspaceId"].Value)
	assert.Equal(t, true, args["enabled"].Value)
	assert.Equal(t, "claude-opus-5-5", args["model"].Value)
	assert.Equal(t, "channel_only", args["guestPolicy"].Value)
	assert.Equal(t, "Answer in English.", args["instructions"].Value)
}

func TestSlackChannelArgs(t *testing.T) {
	// Synthetic: a disabled channel with a stored reply mode and nothing
	// else set at any level.
	c := decodeAPI[anthropic.BetaClaudeTagSlackChannel](t, `{
		"id": "slch_01", "type": "slack_channel",
		"slack": {"channel_id": "C0123ABCD", "workspace_id": "T0123ABCD"},
		"settings": {
			"enabled": false, "model": null, "environment_id": null,
			"guest_policy": {"type": "restrict"}, "instructions": null,
			"reply_mode": {"type": "mention_only"}
		}
	}`)
	args := slackChannelArgs(c)
	assert.Equal(t, "C0123ABCD", args["slackChannelId"].Value)
	assert.Equal(t, false, args["enabled"].Value)
	assert.Nil(t, args["model"].Value)
	assert.Nil(t, args["instructions"].Value)
	assert.Equal(t, "restrict", args["guestPolicy"].Value)
	assert.Equal(t, "mention_only", args["replyMode"].Value)

	// Synthetic: no stored reply mode reads as null.
	none := decodeAPI[anthropic.BetaClaudeTagSlackChannel](t, `{"id": "slch_02", "settings": {"enabled": true, "reply_mode": null}}`)
	assert.Nil(t, slackChannelArgs(none)["replyMode"].Value)
}

func TestSlackChannelListNamesSlackWorkspace(t *testing.T) {
	// Synthetic: the channel list is keyed by Slack's workspace id and asks
	// for inherited settings.
	client := testAdminClient(t, func(w http.ResponseWriter, r *http.Request) {
		assert.Equal(t, "/v1/organizations/claude_tag/slack_channels", r.URL.Path)
		assert.Equal(t, "T0123ABCD", r.URL.Query().Get("slack_workspace_id"))
		assert.Equal(t, "true", r.URL.Query().Get("include_inherited"))
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"data":[{"id":"slch_01"}],"next_page":null}`))
	})
	got, err := collectCursorPages(client.Beta.Organization.ClaudeTag.SlackChannels.List(context.Background(),
		anthropic.BetaOrganizationClaudeTagSlackChannelListParams{SlackWorkspaceID: "T0123ABCD", Limit: anthropic.Int(100), IncludeInherited: anthropic.Bool(true)}))
	require.NoError(t, err)
	require.Len(t, got, 1)
}
