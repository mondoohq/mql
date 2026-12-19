// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"encoding/json"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	bqconnrest "google.golang.org/api/bigqueryconnection/v1"
)

func TestBigqueryMcpConfigOf(t *testing.T) {
	// Synthetic: field names from McpProperties and OAuthConfig of
	// bigqueryconnection/v1 in google.golang.org/api v0.319.0; no MCP
	// connection was available to read.
	body := `{"name":"projects/p1/locations/us/connections/mcp","mcp":{
	  "serverUrl":"https://user:pw@mcp.example.com/mcp?token=x",
	  "allowedTools":"ALL_TOOLS",
	  "oauthConfig":{"grantType":"CLIENT_CREDENTIALS","scopes":["read","write"],"clientId":"app-1","clientSecretSet":true,"clientSecretVersion":"projects/p1/secrets/mcp/versions/2","clientSecret":"never-returned"}}}`
	var c bqconnrest.Connection
	require.NoError(t, json.Unmarshal([]byte(body), &c))
	cfg := bigqueryMcpConfigOf(&c)
	assert.Equal(t, "mcp.example.com", cfg.serverUrlHost)
	assert.Equal(t, "https", cfg.serverUrlScheme)
	assert.Equal(t, "ALL_TOOLS", cfg.allowedTools)
	assert.Equal(t, "CLIENT_CREDENTIALS", cfg.grantType)
	assert.Equal(t, []any{"read", "write"}, cfg.scopes)
	assert.Equal(t, "app-1", cfg.clientId)
	assert.True(t, cfg.clientSecretSet)
	assert.Equal(t, "projects/p1/secrets/mcp/versions/2", cfg.clientSecretVersion)

	// Synthetic: an MCP connection without OAuth.
	var plain bqconnrest.Connection
	require.NoError(t, json.Unmarshal([]byte(`{"mcp":{"serverUrl":"https://bigquery.googleapis.com/mcp"}}`), &plain))
	cfg = bigqueryMcpConfigOf(&plain)
	assert.Equal(t, "bigquery.googleapis.com", cfg.serverUrlHost)
	assert.Empty(t, cfg.allowedTools)
	assert.False(t, cfg.clientSecretSet)
	assert.Equal(t, []any{}, cfg.scopes)

	// Synthetic: not an MCP connection.
	cfg = bigqueryMcpConfigOf(&bqconnrest.Connection{})
	assert.Empty(t, cfg.serverUrlHost)
	assert.Equal(t, []any{}, cfg.scopes)
	assert.Equal(t, []any{}, bigqueryMcpConfigOf(nil).scopes)
}
