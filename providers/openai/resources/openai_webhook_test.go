// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"net/http"
	"testing"

	"github.com/openai/openai-go/v4"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
)

// No organization with webhook endpoints was available, so the fixtures are
// Synthetic: built from the JSON tags of openai-go v4.14.0
// (adminorganizationwebhook.go, adminorganizationwebhookeventtype.go).

func TestURLHostScheme(t *testing.T) {
	// Synthetic: user info, port, path and query are dropped.
	host, scheme := urlHostScheme("HTTPS://user:s3cret@Hooks.Example.com:8443/openai?token=abc")
	assert.Equal(t, "hooks.example.com", host)
	assert.Equal(t, "https", scheme)

	host, scheme = urlHostScheme("://not a url")
	assert.Empty(t, host)
	assert.Empty(t, scheme)
}

func TestWebhookEndpointArgs(t *testing.T) {
	// Synthetic: a legacy endpoint whose updated_at is null.
	e := decodeJSON[openai.OrganizationWebhookEndpoint](t, `{
		"id": "whep_0001",
		"object": "webhook_endpoint",
		"created_at": 1764720000,
		"event_types": ["batch.completed", "response.failed"],
		"name": "alerts",
		"signing_secret_hint": "whsec_...abcd",
		"updated_at": null,
		"url": "https://hooks.example.com/openai?token=sentinel-url-token"
	}`)
	args := webhookEndpointArgs(e)
	assert.Equal(t, "whep_0001", args["__id"].Value)
	assert.Equal(t, "alerts", args["name"].Value)
	assert.Equal(t, []any{"batch.completed", "response.failed"}, args["eventTypes"].Value)
	assert.Equal(t, "hooks.example.com", args["urlHost"].Value)
	assert.Equal(t, "https", args["urlScheme"].Value)
	assert.Equal(t, "whsec_...abcd", args["signingSecretHint"].Value)
	assert.Equal(t, int64(1764720000), timeValue(t, args, "createdAt").Unix())
	assertNullFields(t, args, "updatedAt")
	assertAbsent(t, args, "sentinel-url-token")
}

func TestWebhookEndpointsList(t *testing.T) {
	// Synthetic: one page holding a single endpoint.
	r := &mqlOpenai{MqlRuntime: newAdminRuntime(t, func(w http.ResponseWriter, req *http.Request) {
		assert.Equal(t, "/v1/organization/webhook_endpoints", req.URL.Path)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"object": "list", "has_more": false, "data": [{
			"id": "whep_0001", "object": "webhook_endpoint", "created_at": 1764720000,
			"event_types": ["batch.completed"], "name": "alerts",
			"signing_secret_hint": "whsec_...abcd", "updated_at": 1764723600,
			"url": "https://hooks.example.com/openai"
		}]}`))
	})}
	list, err := r.webhookEndpoints()
	require.NoError(t, err)
	require.Len(t, list, 1)
	ep := list[0].(*mqlOpenaiWebhookEndpoint)
	assert.Equal(t, "whep_0001", ep.Id.Data)
	assert.Equal(t, "hooks.example.com", ep.UrlHost.Data)
	require.NotNil(t, ep.UpdatedAt.Data)
	assert.Equal(t, int64(1764723600), ep.UpdatedAt.Data.Unix())
}

func TestWebhookEventTypes(t *testing.T) {
	// Synthetic: the event type catalog.
	r := &mqlOpenai{MqlRuntime: newAdminRuntime(t, jsonHandler(t, "/v1/organization/webhook_event_types",
		`{"object": "list", "data": ["batch.completed", "response.failed"]}`))}
	types, err := r.webhookEventTypes()
	require.NoError(t, err)
	assert.Equal(t, []any{"batch.completed", "response.failed"}, types)
	assert.NotEqual(t, plugin.StateIsSet|plugin.StateIsNull, r.WebhookEventTypes.State)
}
