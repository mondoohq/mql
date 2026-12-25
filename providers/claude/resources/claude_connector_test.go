// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"testing"
	"time"

	"github.com/anthropics/anthropic-sdk-go/v2"
	"github.com/stretchr/testify/assert"
)

func TestConnectorArgs(t *testing.T) {
	// Synthetic: a directory connector a member added and an API key changed,
	// shaped after the SDK's response type.
	args := connectorArgs(decodeAPI[anthropic.BetaConnector](t, `{
		"type": "connector",
		"id": "mcpsrv_01",
		"name": "Example",
		"enabled": true,
		"installation_source": "directory",
		"managed_auth": true,
		"directory_connector": {"type": "directory_connector", "id": "mcpd_01", "name": "Example"},
		"url": "https://MCP.example.com:8443",
		"tool_policies": [{"tool_name": "*", "max_permission": "ask"}, {"tool_name": "delete_item", "max_permission": "blocked"}],
		"created_at": "2026-10-01T09:30:00Z",
		"created_by": {"type": "user_actor", "user_id": "user_01", "name": null, "email_address": null},
		"updated_at": "2026-10-02T09:30:00Z",
		"updated_by": {"type": "api_actor", "api_key_id": "apikey_01"}
	}`))
	assert.Equal(t, "mcpsrv_01", args["__id"].Value)
	assert.Equal(t, true, args["enabled"].Value)
	assert.Equal(t, true, args["managedAuthEnabled"].Value)
	assert.Equal(t, "directory", args["installationSource"].Value)
	assert.Equal(t, "mcpd_01", args["directoryConnectorId"].Value)
	assert.Equal(t, "mcp.example.com", args["urlHost"].Value)
	assert.Equal(t, "https", args["urlScheme"].Value)
	assert.Equal(t, map[string]any{"*": "ask", "delete_item": "blocked"}, args["toolPolicies"].Value)
	assert.Equal(t, "user_actor", args["createdByType"].Value)
	assert.Equal(t, "user_01", args["createdByActorId"].Value)
	assert.Nil(t, args["createdByService"].Value)
	assert.Equal(t, "api_actor", args["updatedByType"].Value)
	assert.Equal(t, "apikey_01", args["updatedByActorId"].Value)

	// Synthetic: a custom connector Anthropic added and nobody changed.
	args = connectorArgs(decodeAPI[anthropic.BetaConnector](t, `{
		"id": "mcpsrv_02",
		"name": null,
		"enabled": false,
		"installation_source": "custom",
		"managed_auth": false,
		"directory_connector": null,
		"url": null,
		"tool_policies": [],
		"created_at": "2026-10-01T09:30:00Z",
		"created_by": {"type": "system_actor", "service": "default-connectors"},
		"updated_by": null
	}`))
	assert.Equal(t, false, args["enabled"].Value)
	assert.Equal(t, "system_actor", args["createdByType"].Value)
	assert.Equal(t, "default-connectors", args["createdByService"].Value)
	assert.Equal(t, map[string]any{}, args["toolPolicies"].Value)
	for _, field := range []string{"name", "directoryConnectorId", "urlHost", "urlScheme", "createdByActorId", "updatedAt", "updatedByType", "updatedByActorId"} {
		assert.Nil(t, args[field].Value, field)
	}
}

func TestConnectorRequestArgs(t *testing.T) {
	// Synthetic: a request an Admin API key approved.
	args := connectorRequestArgs(decodeAPI[anthropic.BetaConnectorRequest](t, `{
		"type": "connector_request",
		"directory_connector": {"id": "mcpd_01", "name": "Example", "url": "https://mcp.example.com"},
		"connector_id": "mcpsrv_01",
		"blocked": false,
		"status": "approved",
		"created_at": "2026-10-01T09:30:00Z",
		"latest_requested_at": "2026-10-03T09:30:00Z",
		"resolved_at": "2026-10-04T09:30:00Z",
		"resolved_by": {"type": "api_actor", "api_key_id": "apikey_01"}
	}`))
	assert.Equal(t, "mcpd_01", args["directoryConnectorId"].Value)
	assert.Equal(t, "Example", args["directoryConnectorName"].Value)
	assert.Equal(t, "mcp.example.com", args["urlHost"].Value)
	assert.Equal(t, "approved", args["status"].Value)
	assert.Equal(t, time.Date(2026, 10, 3, 9, 30, 0, 0, time.UTC), *args["latestRequestedAt"].Value.(*time.Time))
	assert.Equal(t, time.Date(2026, 10, 4, 9, 30, 0, 0, time.UTC), *args["resolvedAt"].Value.(*time.Time))
	assert.Equal(t, "api_actor", args["resolvedByType"].Value)
	assert.Equal(t, "apikey_01", args["resolvedByActorId"].Value)

	// Synthetic: a pending request has no decision.
	args = connectorRequestArgs(decodeAPI[anthropic.BetaConnectorRequest](t, `{
		"directory_connector": {"id": "mcpd_02", "name": null, "url": null},
		"connector_id": null, "blocked": true, "status": "pending",
		"created_at": "2026-10-01T09:30:00Z", "latest_requested_at": "2026-10-01T09:30:00Z",
		"resolved_at": null, "resolved_by": null
	}`))
	assert.Equal(t, true, args["blocked"].Value)
	for _, field := range []string{"directoryConnectorName", "urlHost", "resolvedAt", "resolvedByType", "resolvedByActorId"} {
		assert.Nil(t, args[field].Value, field)
	}
}

func TestConnectorRequesterArgs(t *testing.T) {
	requester := func(user, at string) anthropic.BetaConnectorRequestRequester {
		return decodeAPI[anthropic.BetaConnectorRequestRequester](t, `{
			"actor": {"type": "user_actor", "user_id": "`+user+`"},
			"created_at": "`+at+`", "status": "denied",
			"resolved_at": "2026-10-04T09:30:00Z",
			"resolved_by": {"type": "user_actor", "user_id": "user_09"}
		}`)
	}
	// Synthetic: one member's request an owner denied.
	args := connectorRequesterArgs("mcpd_01", requester("user_01", "2026-10-01T09:30:00Z"))
	assert.Equal(t, "denied", args["status"].Value)
	assert.Equal(t, "user_09", args["resolvedByActorId"].Value)

	// Synthetic: the listing, the member and the time each tell requests apart;
	// a member who asks again has one entry per request.
	ids := map[any]bool{args["__id"].Value: true}
	ids[connectorRequesterArgs("mcpd_02", requester("user_01", "2026-10-01T09:30:00Z"))["__id"].Value] = true
	ids[connectorRequesterArgs("mcpd_01", requester("user_02", "2026-10-01T09:30:00Z"))["__id"].Value] = true
	ids[connectorRequesterArgs("mcpd_01", requester("user_01", "2026-10-01T09:30:00.5Z"))["__id"].Value] = true
	assert.Len(t, ids, 4)
}
