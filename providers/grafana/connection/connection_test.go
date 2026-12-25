// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package connection

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/providers-sdk/v1/inventory"
	"go.mondoo.com/mql/providers-sdk/v1/vault"
)

// newTestAsset builds a minimal asset wired to conf, matching the shape expected
// by plugin.NewConnection (which reads asset.Connections[0]).
func newTestAsset(conf *inventory.Config) *inventory.Asset {
	asset := &inventory.Asset{}
	asset.Connections = []*inventory.Config{conf}
	return asset
}

func TestNewGrafanaConnection_Success(t *testing.T) {
	conf := &inventory.Config{
		Type:    "grafana",
		Options: map[string]string{"url": "https://grafana.example.com"},
		Credentials: []*vault.Credential{
			vault.NewPasswordCredential("", "test-token"),
		},
	}
	asset := newTestAsset(conf)

	conn, err := NewGrafanaConnection(1, asset, conf)
	require.NoError(t, err)
	require.NotNil(t, conn)

	assert.Equal(t, "https://grafana.example.com", conn.BaseURL())
	assert.Equal(t, "", conn.OrgID())

	platform, err := conn.PlatformInfo()
	require.NoError(t, err)
	assert.Equal(t, "grafana-org", platform.Name)
	assert.Equal(t, "api", platform.Kind)
}

func TestNewGrafanaConnection_MissingToken(t *testing.T) {
	// Clear any ambient env token so the test is deterministic.
	t.Setenv("GRAFANA_TOKEN", "")

	conf := &inventory.Config{
		Type:    "grafana",
		Options: map[string]string{"url": "https://grafana.example.com"},
	}
	asset := newTestAsset(conf)

	_, err := NewGrafanaConnection(1, asset, conf)
	require.Error(t, err)
	assert.True(t, strings.Contains(strings.ToLower(err.Error()), "token"),
		"error should mention token, got: %s", err.Error())
}

func TestNewGrafanaConnection_MissingURL(t *testing.T) {
	t.Setenv("GRAFANA_URL", "")

	conf := &inventory.Config{
		Type: "grafana",
		Credentials: []*vault.Credential{
			vault.NewPasswordCredential("", "test-token"),
		},
	}
	asset := newTestAsset(conf)

	_, err := NewGrafanaConnection(1, asset, conf)
	require.Error(t, err)
	assert.True(t, strings.Contains(err.Error(), "URL"),
		"error should mention URL, got: %s", err.Error())
}

func TestNewGrafanaConnection_EnvFallback(t *testing.T) {
	t.Setenv("GRAFANA_TOKEN", "env-token")
	t.Setenv("GRAFANA_URL", "https://env.grafana.example.com")

	conf := &inventory.Config{
		Type: "grafana",
	}
	asset := newTestAsset(conf)

	conn, err := NewGrafanaConnection(1, asset, conf)
	require.NoError(t, err)
	assert.Equal(t, "https://env.grafana.example.com", conn.BaseURL())
}

func TestNewGrafanaConnection_URLTrailingSlash(t *testing.T) {
	conf := &inventory.Config{
		Type:    "grafana",
		Options: map[string]string{"url": "https://grafana.example.com/"},
		Credentials: []*vault.Credential{
			vault.NewPasswordCredential("", "test-token"),
		},
	}
	asset := newTestAsset(conf)

	conn, err := NewGrafanaConnection(1, asset, conf)
	require.NoError(t, err)
	assert.Equal(t, "https://grafana.example.com", conn.BaseURL(),
		"BaseURL must strip trailing slash")
}

func TestGrafanaConnection_Get(t *testing.T) {
	var capturedAuth, capturedAccept string

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		capturedAuth = r.Header.Get("Authorization")
		capturedAccept = r.Header.Get("Accept")
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"id":1,"name":"Main Org."}`))
	}))
	t.Cleanup(srv.Close)

	conf := &inventory.Config{
		Type:    "grafana",
		Options: map[string]string{"url": srv.URL},
		Credentials: []*vault.Credential{
			vault.NewPasswordCredential("", "testtoken"),
		},
	}
	asset := newTestAsset(conf)

	conn, err := NewGrafanaConnection(1, asset, conf)
	require.NoError(t, err)

	resp, err := conn.Get(context.Background(), "/api/org")
	require.NoError(t, err)
	defer resp.Body.Close()

	assert.Equal(t, "Bearer testtoken", capturedAuth)
	assert.Equal(t, "application/json", capturedAccept)
	assert.Equal(t, http.StatusOK, resp.StatusCode)

	body, err := io.ReadAll(resp.Body)
	require.NoError(t, err)
	assert.NotEmpty(t, body)
}

func TestGrafanaConnection_Identifier(t *testing.T) {
	const prefix = "//platformid.api.mondoo.app/runtime/grafana/address/"
	tests := []struct {
		name  string
		url   string
		orgID int64
		want  string
	}{
		// Measured: two grafana/grafana 13.4.0 containers, 2026-12-21. Both
		// call their first organization 1.
		{"first server", "http://127.0.0.1:13000", 1, "127.0.0.1:13000/org/1"},
		{"second server", "http://127.0.0.1:13001", 1, "127.0.0.1:13001/org/1"},
		// Synthetic: spellings of one address; no target showed these.
		{"another organization", "https://grafana.example.com", 2, "grafana.example.com/org/2"},
		{"default https port and case", "https://Grafana.Example.com:443", 2, "grafana.example.com/org/2"},
		{"default http port", "http://grafana.example.com:80", 2, "grafana.example.com/org/2"},
		{"served from a subpath", "https://example.com/grafana", 1, "example.com/grafana/org/1"},
		{"IPv6", "http://[::1]:3000", 1, "[::1]:3000/org/1"},
		{"organization not readable", "https://grafana.example.com", 0, "grafana.example.com"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			conf := &inventory.Config{
				Type:        "grafana",
				Options:     map[string]string{"url": tt.url},
				Credentials: []*vault.Credential{vault.NewPasswordCredential("", "test-token")},
			}
			conn, err := NewGrafanaConnection(1, newTestAsset(conf), conf)
			require.NoError(t, err)
			assert.Equal(t, prefix+tt.want, conn.Identifier(tt.orgID))
		})
	}
}

func TestGrafanaConnection_GetBasicAuth(t *testing.T) {
	var user, pass string
	var ok bool
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		user, pass, ok = r.BasicAuth()
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(srv.Close)

	conf := &inventory.Config{
		Type:    "grafana",
		Options: map[string]string{"url": srv.URL},
		Credentials: []*vault.Credential{
			vault.NewPasswordCredential("admin", "s3cret"),
		},
	}
	conn, err := NewGrafanaConnection(1, newTestAsset(conf), conf)
	require.NoError(t, err)

	resp, err := conn.Get(context.Background(), "/api/admin/settings")
	require.NoError(t, err)
	defer resp.Body.Close()

	require.True(t, ok, "request must carry basic auth")
	assert.Equal(t, "admin", user)
	assert.Equal(t, "s3cret", pass)
}

func TestNewGrafanaConnection_UserWithoutPassword(t *testing.T) {
	t.Setenv("GRAFANA_TOKEN", "envtoken")
	conf := &inventory.Config{
		Type:    "grafana",
		Options: map[string]string{"url": "https://grafana.example.com"},
		Credentials: []*vault.Credential{
			vault.NewPasswordCredential("admin", ""),
		},
	}
	_, err := NewGrafanaConnection(1, newTestAsset(conf), conf)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "password")
}
