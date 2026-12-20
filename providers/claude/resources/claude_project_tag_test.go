// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"testing"
	"time"

	"github.com/anthropics/anthropic-sdk-go/v2"
	"github.com/stretchr/testify/assert"
)

func TestProjectTagKeyArgsActive(t *testing.T) {
	// Synthetic: shaped like the project tag key object of the v2.21.0 SDK;
	// no target showed this.
	k := decodeAPI[anthropic.BetaProjectTagKey](t, `{
		"id": "tkey_01",
		"type": "project_tag_key",
		"key": "cost-center",
		"allow_any_value": false,
		"archived_at": null,
		"created_at": "2026-11-01T00:00:00Z"
	}`)
	args := projectTagKeyArgs(k)

	assert.Equal(t, "tkey_01", args["__id"].Value)
	assert.Equal(t, "cost-center", args["key"].Value)
	assert.Equal(t, false, args["allowAnyValue"].Value)
	assert.Equal(t, false, args["archived"].Value)
	assert.Nil(t, args["archivedAt"].Value)
	// The v2.21.0 shape has no allow_on_chats_and_sessions: null, not false.
	assert.Nil(t, args["allowOnChatsAndSessions"].Value)
	assert.Equal(t, time.Date(2026, 11, 1, 0, 0, 0, 0, time.UTC), args["createdAt"].Value.(*time.Time).UTC())
}

func TestProjectTagKeyArgsArchived(t *testing.T) {
	// Synthetic: an archived key that allows any value; no target showed this.
	k := decodeAPI[anthropic.BetaProjectTagKey](t, `{
		"id": "tkey_02",
		"key": "team",
		"allow_any_value": true,
		"archived_at": "2026-12-01T00:00:00Z",
		"created_at": "2026-11-01T00:00:00Z"
	}`)
	args := projectTagKeyArgs(k)

	assert.Equal(t, true, args["allowAnyValue"].Value)
	assert.Equal(t, true, args["archived"].Value)
	assert.Equal(t, time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC), args["archivedAt"].Value.(*time.Time).UTC())
}

func TestProjectTagKeyArgsAllowOnChatsAndSessions(t *testing.T) {
	// Synthetic: shaped like the project tag key object of the v2.22.0 SDK;
	// no target showed this.
	on := projectTagKeyArgs(decodeAPI[anthropic.BetaProjectTagKey](t, `{
		"id": "tkey_03", "key": "cost-center", "allow_any_value": false,
		"allow_on_chats_and_sessions": true, "archived_at": null
	}`))
	assert.Equal(t, true, on["allowOnChatsAndSessions"].Value)

	off := projectTagKeyArgs(decodeAPI[anthropic.BetaProjectTagKey](t, `{
		"id": "tkey_04", "key": "team", "allow_any_value": true,
		"allow_on_chats_and_sessions": false, "archived_at": null
	}`))
	assert.Equal(t, false, off["allowOnChatsAndSessions"].Value)
}

func TestProjectTagValueArgs(t *testing.T) {
	// Synthetic: shaped like the project tag value object of the v2.21.0 SDK;
	// no target showed this.
	v := decodeAPI[anthropic.BetaProjectTagValue](t, `{
		"type": "project_tag_value",
		"project_tag_key_id": "tkey_01",
		"value": "R&D",
		"archived_at": null,
		"created_at": "2026-11-02T00:00:00Z"
	}`)
	args := projectTagValueArgs("tkey_other", v)
	assert.Equal(t, "tkey_01/R&D", args["__id"].Value)
	assert.Equal(t, "R&D", args["value"].Value)
	assert.Equal(t, false, args["archived"].Value)
	assert.Nil(t, args["archivedAt"].Value)

	// Synthetic: the same value text under another key gets its own id.
	other := decodeAPI[anthropic.BetaProjectTagValue](t, `{"value": "R&D", "archived_at": "2026-12-01T00:00:00Z"}`)
	otherArgs := projectTagValueArgs("tkey_09", other)
	assert.Equal(t, "tkey_09/R&D", otherArgs["__id"].Value)
	assert.Equal(t, true, otherArgs["archived"].Value)
}
