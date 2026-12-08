// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"encoding/json"
	"testing"

	"github.com/auth0/go-auth0/v3/management"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestRateLimitConfiguration(t *testing.T) {
	decode := func(data string) *management.RateLimitPolicy {
		t.Helper()
		var p management.RateLimitPolicy
		require.NoError(t, json.Unmarshal([]byte(data), &p))
		return &p
	}

	// Synthetic: each configuration shape the API documents; no target showed this.
	block := decode(`{"id": "rlp_1", "resource": "oauth_authentication_api", "consumer": "client",
		"consumer_selector": "client_id:abc", "configuration": {"action": "block", "limit": 20}}`)
	action, limit, uri := rateLimitConfiguration(block.Configuration)
	require.NotNil(t, action)
	require.NotNil(t, limit)
	assert.Equal(t, "block", *action)
	assert.Equal(t, 20, *limit)
	assert.Nil(t, uri)

	redirect := decode(`{"id": "rlp_2", "configuration": {"action": "redirect", "limit": 5, "redirect_uri": "https://example.com/slow-down"}}`)
	action, limit, uri = rateLimitConfiguration(redirect.Configuration)
	require.NotNil(t, action)
	require.NotNil(t, limit)
	require.NotNil(t, uri)
	assert.Equal(t, "redirect", *action)
	assert.Equal(t, 5, *limit)
	assert.Equal(t, "https://example.com/slow-down", *uri)

	allow := decode(`{"id": "rlp_3", "configuration": {"action": "allow"}}`)
	action, limit, uri = rateLimitConfiguration(allow.Configuration)
	require.NotNil(t, action)
	assert.Equal(t, "allow", *action)
	assert.Nil(t, limit)
	assert.Nil(t, uri)

	action, limit, uri = rateLimitConfiguration(nil)
	assert.Nil(t, action)
	assert.Nil(t, limit)
	assert.Nil(t, uri)
}

func TestRateLimitSelectorClientID(t *testing.T) {
	// Synthetic: the selector forms the SDK documents.
	assert.Equal(t, "abc123", rateLimitSelectorClientID("client_id:abc123"))
	assert.Equal(t, "https://app.example.com/client.json", rateLimitSelectorClientID("client_id:https://app.example.com/client.json"))
	assert.Equal(t, "", rateLimitSelectorClientID("third_party_clients"))
	assert.Equal(t, "", rateLimitSelectorClientID("cimd_clients"))
	assert.Equal(t, "", rateLimitSelectorClientID("default"))
}
