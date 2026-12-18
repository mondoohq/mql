// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"encoding/json"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Synthetic: fields from the OAuth Clients reference,
// https://developer.zendesk.com/api-reference/ticketing/oauth/oauth_clients/
// (the list response truncates secret as "af3t24tfj34h43s...").
const oauthClientsJSON = `{
  "clients": [
    {
      "id": 223443, "name": "Good Housekeeping", "identifier": "good_housekeeping",
      "company": "Good Housekeeping", "description": "Internal tool",
      "kind": "confidential", "global": false, "enforce_token_expiration": true,
      "redirect_uri": ["https://example.com/callback"],
      "scope": "read tickets:write", "secret": "af3t24tfj34h43s...",
      "user_id": 8678530, "created_at": "2009-05-13T00:07:08Z", "updated_at": "2011-07-22T00:11:12Z"
    },
    {
      "id": 8678530, "name": "Legacy", "identifier": "legacy", "kind": "public",
      "redirect_uri": "https://example.com/a https://example.com/b",
      "scopes": ["read"], "secret": "f3t24tfj34h43sd...", "user_id": null
    }
  ],
  "next_page": null, "previous_page": null, "count": 2
}`

// Synthetic: fields from the OAuth Tokens reference,
// https://developer.zendesk.com/api-reference/ticketing/oauth/oauth_tokens/
// (list responses carry only the first 10 characters of token).
const oauthTokensJSON = `{
  "tokens": [
    {
      "id": 223443, "client_id": 223443, "user_id": 8678530, "scopes": ["read"],
      "token": "af3345kdj3", "refresh_token": "31048ba4d7",
      "created_at": "2009-05-13T00:07:08Z", "used_at": "2012-03-01T00:00:00Z",
      "expires_at": null, "refresh_token_expires_at": null
    },
    {
      "id": 8678530, "client_id": 99999, "user_id": 8678530, "scopes": ["read", "write"],
      "token": "923dk2l3k2", "created_at": "2009-05-13T00:07:08Z",
      "expires_at": "2030-01-01T00:00:00Z"
    }
  ],
  "meta": {"has_more": false}
}`

// Synthetic: from the Webhooks reference,
// https://developer.zendesk.com/api-reference/webhooks/webhooks-api/webhooks/
const webhooksJSON = `{
  "webhooks": [
    {
      "id": "01EJFTSCC78X5V07NPY2MHR00M", "name": "Example Webhook", "description": "Notify the CRM",
      "endpoint": "https://example.com/status/200", "http_method": "POST", "request_format": "json",
      "status": "active", "subscriptions": ["conditional_ticket_events"],
      "authentication": {"type": "basic_auth", "add_position": "header",
        "data": {"username": "example_username", "password": "example_password"}},
      "custom_headers": {"X-Tenant": "acme", "X-Api-Key": "header-secret-value"},
      "created_at": "2020-10-20T08:16:28Z", "created_by": "1234567",
      "updated_at": "2020-10-20T08:16:28Z", "updated_by": "1234567"
    },
    {
      "id": "01EJFTSCC78X5V07NPY2MHR00N", "name": "Plain", "endpoint": "http://hook-user:secret-in-url@example.com:8080/hook?token=query-secret",
      "http_method": "GET", "request_format": "json", "status": "inactive", "subscriptions": []
    }
  ],
  "meta": {"has_more": false, "after_cursor": "x", "before_cursor": "y"},
  "links": {"next": null, "prev": null}
}`

func integrationRoutes() map[string]string {
	r := userRoutes()
	r["/api/v2/oauth/clients"] = oauthClientsJSON
	r["/api/v2/oauth/tokens"] = oauthTokensJSON
	r["/api/v2/webhooks"] = webhooksJSON
	return r
}

// Synthetic: the oauthClientsJSON fixture.
func TestOAuthClients(t *testing.T) {
	runtime, _ := newTestRuntime(t, integrationRoutes())
	list := testRoot(t, runtime).GetOauthClients()
	require.NoError(t, list.Error)
	require.Len(t, list.Data, 2)

	c := list.Data[0].(*mqlZendeskOauthClient)
	assert.Equal(t, "confidential", c.Kind.Data)
	assert.True(t, c.TokenExpirationEnforced.Data)
	assert.Equal(t, []any{"https://example.com/callback"}, c.RedirectUris.Data)
	assert.Equal(t, []any{"read", "tickets:write"}, c.Scopes.Data, "falls back to the scope string")
	u := c.GetUser()
	require.NoError(t, u.Error)
	assert.Equal(t, "James A. Rosen", u.Data.Name.Data)

	legacy := list.Data[1].(*mqlZendeskOauthClient)
	assert.Equal(t, []any{"https://example.com/a", "https://example.com/b"}, legacy.RedirectUris.Data)
	assert.Equal(t, []any{"read"}, legacy.Scopes.Data)
	assert.True(t, legacy.TokenExpirationEnforced.IsNull())
	assert.True(t, legacy.GetUser().IsNull())
}

// Synthetic: the oauthTokensJSON fixture.
func TestOAuthTokens(t *testing.T) {
	runtime, api := newTestRuntime(t, integrationRoutes())
	list := testRoot(t, runtime).GetOauthTokens()
	require.NoError(t, list.Error)
	require.Len(t, list.Data, 2)
	assert.Equal(t, "true", api.last("/api/v2/oauth/tokens").URL.Query().Get("all"),
		"tokens created in Admin Center are included")

	tok := list.Data[0].(*mqlZendeskOauthToken)
	assert.True(t, tok.ExpiresAt.IsNull(), "a token that never expires reads null")
	require.NotNil(t, tok.LastUsedAt.Data)
	cl := tok.GetClient()
	require.NoError(t, cl.Error)
	assert.Equal(t, "good_housekeeping", cl.Data.Identifier.Data)

	global := list.Data[1].(*mqlZendeskOauthToken)
	require.NotNil(t, global.ExpiresAt.Data)
	assert.True(t, global.GetClient().IsNull(), "a client outside the account's list reads null")
}

// The decoders must not keep secrets, token values, webhook credentials or
// custom header values.
// Synthetic: the integration fixtures, which carry placeholder secrets.
func TestIntegrationDecodersDropSecrets(t *testing.T) {
	var clients struct {
		Clients []oauthClientRecord `json:"clients"`
	}
	require.NoError(t, json.Unmarshal([]byte(oauthClientsJSON), &clients))
	var tokens struct {
		Tokens []oauthTokenRecord `json:"tokens"`
	}
	require.NoError(t, json.Unmarshal([]byte(oauthTokensJSON), &tokens))
	var hooks struct {
		Webhooks []webhookRecord `json:"webhooks"`
	}
	require.NoError(t, json.Unmarshal([]byte(webhooksJSON), &hooks))

	out, err := json.Marshal([]any{clients, tokens, hooks})
	require.NoError(t, err)
	for _, secret := range []string{"af3t24tfj34h43s", "f3t24tfj34h43sd", "af3345kdj3", "31048ba4d7",
		"923dk2l3k2", "example_password", "example_username", "header-secret-value",
		"secret-in-url", "query-secret", "/hook"} {
		assert.NotContains(t, string(out), secret)
	}
}

// Synthetic: the webhooksJSON fixture.
func TestWebhooks(t *testing.T) {
	runtime, _ := newTestRuntime(t, integrationRoutes())
	list := testRoot(t, runtime).GetWebhooks()
	require.NoError(t, list.Error)
	require.Len(t, list.Data, 2)

	w := list.Data[0].(*mqlZendeskWebhook)
	assert.Equal(t, "01EJFTSCC78X5V07NPY2MHR00M", w.Id.Data)
	assert.Equal(t, "example.com", w.UrlHost.Data)
	assert.Equal(t, "https", w.UrlScheme.Data)
	assert.True(t, w.Active.Data)
	assert.Equal(t, "basic_auth", w.AuthenticationType.Data)
	assert.Equal(t, "header", w.AuthenticationAddPosition.Data)
	assert.Equal(t, []any{"X-Api-Key", "X-Tenant"}, w.CustomHeaderNames.Data)
	assert.Equal(t, []any{"conditional_ticket_events"}, w.Subscriptions.Data)

	plain := list.Data[1].(*mqlZendeskWebhook)
	assert.True(t, plain.AuthenticationType.IsNull(), "no authentication reads null")
	assert.Empty(t, plain.CustomHeaderNames.Data)
	assert.False(t, plain.Active.Data)
	assert.True(t, plain.Active.IsSet() && !plain.Active.IsNull(), "inactive reads false, not null")
	assert.Equal(t, "example.com:8080", plain.UrlHost.Data)
	assert.Equal(t, "http", plain.UrlScheme.Data)
}

// Synthetic: endpoint and status values no fixture shows.
func TestWebhookEndpointAndStatusDecoding(t *testing.T) {
	var w webhookRecord
	require.NoError(t, json.Unmarshal([]byte(`{"endpoint":"not a url","status":"paused"}`), &w))
	host, scheme := w.endpointParts()
	assert.Nil(t, host, "unparseable endpoint reads null")
	assert.Nil(t, scheme)
	assert.Nil(t, statusActive(w.Status), "unknown status reads null")

	require.NoError(t, json.Unmarshal([]byte(`{"endpoint":null}`), &w))
	host, _ = w.endpointParts()
	assert.Nil(t, host)
	assert.Nil(t, statusActive(nil))
}
