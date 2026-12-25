// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/go-openapi/runtime"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/inventory"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers-sdk/v1/vault"
	"go.mondoo.com/mql/providers/portainer/connection"
	"go.mondoo.com/mql/utils/syncx"
)

// testPortainerRuntime connects to a test server standing in for Portainer.
// The server answers the two calls a connection makes on connect, and hands
// every GET of /api<path> and below it to h.
func testPortainerRuntime(t *testing.T, path string, h http.HandlerFunc) *plugin.Runtime {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/api/system/status":
			_, _ = w.Write([]byte(`{"InstanceID":"test-instance","Version":"2.45.6"}`))
		case "/api/endpoints":
			_, _ = w.Write([]byte(`[]`))
		default:
			if p := "/api" + path; r.URL.Path != p && !strings.HasPrefix(r.URL.Path, p+"/") {
				http.NotFound(w, r)
				return
			}
			assert.Equal(t, http.MethodGet, r.Method)
			h(w, r)
		}
	}))
	t.Cleanup(srv.Close)

	conn, err := connection.NewPortainerConnection(1, &inventory.Asset{}, &inventory.Config{
		Options:     map[string]string{connection.OptionAddress: srv.URL},
		Credentials: []*vault.Credential{{Type: vault.CredentialType_password, Secret: []byte("ptr_token")}},
	})
	require.NoError(t, err)
	return &plugin.Runtime{Connection: conn, Resources: &syncx.Map[plugin.Resource]{}}
}

// testPortainer returns the root resource on a test server that hands GET
// /api<path> to h.
func testPortainer(t *testing.T, path string, h http.HandlerFunc) *mqlPortainer {
	t.Helper()
	return &mqlPortainer{MqlRuntime: testPortainerRuntime(t, path, h)}
}

// setFeature switches the process-wide feature set for the rest of the test,
// and restores the default at its end.
func setFeature(t *testing.T, f mql.Feature) {
	t.Helper()
	plugin.ReadFeatures([]byte(mql.Features{byte(f)}))
	t.Cleanup(func() { plugin.ReadFeatures([]byte(mql.Features{byte(mql.ResourceContext)})) })
}

// respond answers with status and body.
func respond(status int, body string) http.HandlerFunc {
	return func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(status)
		_, _ = w.Write([]byte(body))
	}
}

// Measured: Portainer CE 2.45.6, 2026-12-20. A standard user's API key reading
// GET /api/roles, /api/registries, /api/edge_jobs, /api/edge_groups and
// /api/edge_stacks, read with curl: each is answered with 403 and this body.
var accessDenied = respond(http.StatusForbidden, `{"message":"Access denied","details":"Unauthorized"}`)

// Measured: Portainer CE 2.45.6, 2026-12-20. An administrator's API key reading
// GET /api/edge_jobs, /api/edge_groups and /api/edge_stacks with Edge Compute
// switched off (the default), read with curl.
var edgeDisabled = respond(http.StatusServiceUnavailable,
	`{"message":"Edge compute features are disabled","details":"Edge compute features are disabled"}`)

// Measured: Portainer CE 2.45.6, 2026-12-20. GET /api/roles with an API key the
// server does not know, read with curl.
var invalidToken = respond(http.StatusUnauthorized, `{"message":"Invalid JWT token","details":"Unauthorized"}`)

// Synthetic: a server failure; no target showed this.
var serverError = respond(http.StatusInternalServerError, `{"message":"Unable to retrieve items from the database"}`)

// Synthetic: the API errors the generated client returns, wrapped the way the
// client-api-go helpers wrap them; no target is needed to build them.
func TestRefusalError(t *testing.T) {
	wrap := func(code int) error {
		return fmt.Errorf("failed to list: %w", runtime.NewAPIError("List", nil, code))
	}

	assert.True(t, errors.Is(refusalError(wrap(403)), llx.ErrForbidden))
	assert.Equal(t, llx.ErrorKind_ERROR_KIND_UNAUTHENTICATED, llx.KindOf(refusalError(wrap(401))))
	assert.Equal(t, llx.ErrorKind_ERROR_KIND_UNSPECIFIED, llx.KindOf(refusalError(wrap(500))))
	assert.Equal(t, llx.ErrorKind_ERROR_KIND_UNSPECIFIED, llx.KindOf(refusalError(wrap(503))),
		"a 503 outside the Edge endpoints is not a disabled feature")
	transport := errors.New("dial tcp: connection refused")
	assert.Same(t, transport, refusalError(transport))

	assert.Equal(t, llx.ErrorKind_ERROR_KIND_NOT_APPLICABLE, llx.KindOf(edgeError(wrap(503))))
	assert.True(t, errors.Is(edgeError(wrap(403)), llx.ErrForbidden))
	assert.Equal(t, llx.ErrorKind_ERROR_KIND_UNSPECIFIED, llx.KindOf(edgeError(wrap(404))))

	assert.Equal(t, llx.ErrorKind_ERROR_KIND_NOT_APPLICABLE, llx.KindOf(licensesError(wrap(404))))
	assert.True(t, errors.Is(licensesError(wrap(403)), llx.ErrForbidden))
	assert.Equal(t, llx.ErrorKind_ERROR_KIND_UNSPECIFIED, llx.KindOf(licensesError(wrap(503))))
}

// Synthetic: the keys that api/http/handler/system/version.go of Portainer
// writes; the values were not read from a server.
func TestVersionDetails(t *testing.T) {
	calls := 0
	p := testPortainer(t, "/system/version", func(w http.ResponseWriter, r *http.Request) {
		calls++
		respond(http.StatusOK, `{"UpdateAvailable":false,"LatestVersion":"","ServerVersion":"2.45.6","VersionSupport":"LTS","ServerEdition":"CE"}`)(w, r)
	})
	assert.Equal(t, "CE", p.GetEdition().Data)
	assert.Equal(t, "LTS", p.GetReleaseLine().Data)
	assert.Equal(t, 1, calls)

	p = testPortainer(t, "/system/version", respond(http.StatusOK, `{"ServerVersion":"2.14.0"}`))
	assert.True(t, p.GetEdition().IsNull(), "a server that does not name its edition")
	assert.True(t, p.GetReleaseLine().IsNull())

	p = testPortainer(t, "/system/version", accessDenied)
	assert.ErrorIs(t, p.GetEdition().Error, llx.ErrForbidden)
}

// Synthetic: an address with a path prefix and user info.
func TestAddress(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.URL.Path == "/portainer/api/endpoints" {
			_, _ = w.Write([]byte(`[]`))
			return
		}
		_, _ = w.Write([]byte(`{"InstanceID":"test-instance","Version":"2.45.6"}`))
	}))
	t.Cleanup(srv.Close)
	host := strings.TrimPrefix(srv.URL, "http://")
	conn, err := connection.NewPortainerConnection(1, &inventory.Asset{}, &inventory.Config{
		Options:     map[string]string{connection.OptionAddress: "http://user:secret@" + host + "/portainer/"},
		Credentials: []*vault.Credential{{Type: vault.CredentialType_password, Secret: []byte("ptr_token")}},
	})
	require.NoError(t, err)
	p := &mqlPortainer{MqlRuntime: &plugin.Runtime{Connection: conn}}
	assert.Equal(t, "http://"+host+"/portainer", p.GetAddress().Data)
}
