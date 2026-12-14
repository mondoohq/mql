// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"net/http"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
)

// Synthetic: a server refusing the schema and node requests; no live server
// was checked.
func TestInstanceListsRefused(t *testing.T) {
	t.Run("collections", func(t *testing.T) {
		assertRefusal(t, func(rt *plugin.Runtime) ([]any, error) {
			return testInstance(t, rt).collections()
		}, "read_collections")
	})
	t.Run("nodes", func(t *testing.T) {
		assertRefusal(t, func(rt *plugin.Runtime) ([]any, error) {
			return testInstance(t, rt).nodes()
		}, "read_nodes")
	})
}

// oidcServer answers the OpenID Connect discovery request with status and
// body, and every other request but the metadata probe with 404.
func oidcServer(t *testing.T, status int, body string) *plugin.Runtime {
	t.Helper()
	srv := newTestServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1/.well-known/openid-configuration" {
			w.WriteHeader(status)
			_, _ = w.Write([]byte(body))
			return
		}
		w.WriteHeader(http.StatusNotFound)
	}))
	t.Cleanup(srv.Close)
	return serverRuntime(t, srv)
}

func TestInitInstanceOIDC(t *testing.T) {
	// Measured: weaviate 1.38.0 in Docker with AUTHENTICATION_OIDC_ISSUER and
	// AUTHENTICATION_OIDC_CLIENT_ID set, 2026-12-09.
	t.Run("configured", func(t *testing.T) {
		args, _, err := initWeaviateInstance(oidcServer(t, http.StatusOK,
			`{"clientId":"weaviate-test","href":"https://accounts.google.com/.well-known/openid-configuration"}`), map[string]*llx.RawData{})
		require.NoError(t, err)
		assert.Equal(t, true, args["oidcEnabled"].Value)
		assert.Equal(t, "https://accounts.google.com/.well-known/openid-configuration", args["oidcIssuer"].Value)
		assert.Equal(t, "weaviate-test", args["oidcClientId"].Value)
	})

	// Measured: weaviate 1.38.0 in Docker without OIDC answers 404, 2026-12-09.
	t.Run("not configured", func(t *testing.T) {
		args, _, err := initWeaviateInstance(oidcServer(t, http.StatusNotFound, ""), map[string]*llx.RawData{})
		require.NoError(t, err)
		assert.Equal(t, false, args["oidcEnabled"].Value)
		assert.Nil(t, args["oidcIssuer"].Value)
		assert.Nil(t, args["oidcClientId"].Value)
	})

	// Synthetic: a server error says nothing about OIDC; no live server
	// showed this.
	t.Run("server error", func(t *testing.T) {
		_, _, err := initWeaviateInstance(oidcServer(t, http.StatusServiceUnavailable, "unavailable"), map[string]*llx.RawData{})
		require.Error(t, err)
	})

	// Synthetic: a proxy refusing the discovery request; no live server
	// showed this.
	t.Run("refused/legacy", func(t *testing.T) {
		args, _, err := initWeaviateInstance(oidcServer(t, http.StatusForbidden, "forbidden"), map[string]*llx.RawData{})
		require.NoError(t, err)
		assert.Equal(t, false, args["oidcEnabled"].Value)
		assert.Nil(t, args["oidcIssuer"].Value)
	})
	t.Run("refused/structured", func(t *testing.T) {
		enableStructuredErrors(t)
		_, _, err := initWeaviateInstance(oidcServer(t, http.StatusForbidden, "forbidden"), map[string]*llx.RawData{})
		assert.ErrorIs(t, err, llx.ErrForbidden)
	})
}

// rbacServer answers the role list and the viewer role with the given status
// and body, and every other request but the metadata probe with 404.
func rbacServer(t *testing.T, listStatus int, listBody string, viewerStatus int, viewerBody string) *plugin.Runtime {
	t.Helper()
	srv := newTestServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/authz/roles":
			w.WriteHeader(listStatus)
			_, _ = w.Write([]byte(listBody))
		case "/v1/authz/roles/viewer":
			w.WriteHeader(viewerStatus)
			_, _ = w.Write([]byte(viewerBody))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	t.Cleanup(srv.Close)
	return serverRuntime(t, srv)
}

func TestInitInstanceRBAC(t *testing.T) {
	const viewerRole = `{"name":"viewer","permissions":[{"action":"read_cluster"}]}`
	const forbidden = `{"error":[{"message":"forbidden action: user 'viewer' has insufficient permissions to read_roles"}]}`

	// Measured: weaviate 1.38.0 in Docker without AUTHORIZATION_RBAC_ENABLED,
	// both anonymous and with an API key, 2026-12-09: the role list is 200 []
	// and the viewer role 404.
	t.Run("rbac off", func(t *testing.T) {
		args, _, err := initWeaviateInstance(rbacServer(t, http.StatusOK, `[]`, http.StatusNotFound, ""), map[string]*llx.RawData{})
		require.NoError(t, err)
		assert.Equal(t, false, args["rbacEnabled"].Value)
	})

	// Measured: weaviate 1.38.0 in Docker with AUTHORIZATION_RBAC_ENABLED and
	// the root user's key, 2026-12-09: the role list holds the predefined roles.
	t.Run("rbac on, caller reads roles", func(t *testing.T) {
		args, _, err := initWeaviateInstance(rbacServer(t, http.StatusOK, `[`+viewerRole+`]`, http.StatusOK, viewerRole), map[string]*llx.RawData{})
		require.NoError(t, err)
		assert.Equal(t, true, args["rbacEnabled"].Value)
	})

	// Measured: weaviate 1.38.0 in Docker with AUTHORIZATION_RBAC_ENABLED and
	// a user given the viewer role, 2026-12-09: the role list is 200 [] and
	// the viewer role 403.
	t.Run("rbac on, caller may not read roles", func(t *testing.T) {
		args, _, err := initWeaviateInstance(rbacServer(t, http.StatusOK, `[]`, http.StatusForbidden, forbidden), map[string]*llx.RawData{})
		require.NoError(t, err)
		assert.Equal(t, true, args["rbacEnabled"].Value)
	})

	// Synthetic: a server error says nothing about RBAC; no live server
	// showed this.
	t.Run("server error", func(t *testing.T) {
		_, _, err := initWeaviateInstance(rbacServer(t, http.StatusServiceUnavailable, "unavailable", http.StatusServiceUnavailable, "unavailable"), map[string]*llx.RawData{})
		require.Error(t, err)
	})

	// Synthetic: an empty role list followed by a failed role read; no live
	// server showed this.
	t.Run("role read fails", func(t *testing.T) {
		_, _, err := initWeaviateInstance(rbacServer(t, http.StatusOK, `[]`, http.StatusInternalServerError, "boom"), map[string]*llx.RawData{})
		require.Error(t, err)
	})
}
