// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package connection

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

// fixtureToken is the token the fixture server accepts.
const fixtureToken = "test-token"

// fixtureStatus lists the fixtures that are not 200 answers. See
// testdata/README.md for where the files come from.
var fixtureStatus = map[string]int{
	"pki-roles.json":         http.StatusNotFound,
	"pki_empty-issuers.json": http.StatusNotFound,
	"pki_empty-roles.json":   http.StatusNotFound,
	"pki_empty-certs.json":   http.StatusNotFound,
	"pki_empty-keys.json":    http.StatusNotFound,

	"ssh-noca-config-ca.json": http.StatusBadRequest,

	"auth-jwt_new-config.json":        http.StatusNotFound,
	"auth-oidc-config.json":           http.StatusNotFound,
	"auth-kubernetes_new-config.json": http.StatusNotFound,
}

// fixtureFile maps a request to the file that holds its answer. The ids in
// issuer and certificate paths are those of the captured server.
func fixtureFile(r *http.Request) string {
	path := strings.TrimPrefix(r.URL.Path, "/v1/")
	switch {
	case strings.HasPrefix(path, "pki_int/issuer/15574e2f"):
		return "pki_int-issuer-imported-root.json"
	case strings.HasPrefix(path, "pki_int/issuer/ba5f4181"):
		return "pki_int-issuer-issuing.json"
	case strings.HasPrefix(path, "pki/issuer/"):
		return "pki-issuer-root.json"
	case path == "pki_int/cert/0f:f8:78:31:34:7c:b9:35:f8:52:e4:31:1f:3d:da:87:9e:79:c5:e1":
		return "pki_int-cert-1.json"
	case path == "pki_int/cert/21:3b:12:7d:05:43:ff:1b:64:bf:0f:9a:4d:ab:20:9d:ba:5c:8a:04":
		return "pki_int-cert-2.json"
	case path == "pki_int/cert/32:2a:52:de:f6:a0:44:8b:96:8f:94:f9:0c:cc:74:81:f0:4d:1b:28":
		return "pki_int-cert-3.json"
	case path == "pki_int/cert/6d:e9:76:7f:5b:a4:b4:de:22:a4:d2:4a:60:c1:1c:4b:1d:57:43:11":
		return "pki_int-cert-4.json"
	case strings.HasPrefix(path, "pki/cert/"):
		return "pki-cert-1.json"
	case strings.HasPrefix(path, "pki_int/roles/"):
		return "pki_int-role-" + strings.TrimPrefix(path, "pki_int/roles/") + ".json"
	case path == "sys/policies/acl":
		return "sys-policies.json"
	case strings.HasPrefix(path, "sys/policies/acl/"):
		return "sys-policy-" + strings.TrimPrefix(path, "sys/policies/acl/") + ".json"
	case path == "sys/raw":
		return "forbidden.json"
	}
	return strings.ReplaceAll(path, "/", "-") + ".json"
}

// newFixtureServer serves testdata the way the captured Vault server did: the
// health endpoints answer everyone, everything else needs the token.
func newFixtureServer(t *testing.T) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			t.Errorf("the provider must only read, got %s %s", r.Method, r.URL.Path)
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		public := r.URL.Path == "/v1/sys/health" || r.URL.Path == "/v1/sys/seal-status"
		if !public && r.Header.Get("X-Vault-Token") != fixtureToken {
			w.WriteHeader(http.StatusForbidden)
			_, _ = w.Write(readFixture(t, "invalid-token.json"))
			return
		}
		if r.URL.Path == "/v1/auth/token/lookup-self" {
			_, _ = w.Write([]byte(`{"data":{"display_name":"token-mql","policies":["default","mql-read"],"ttl":86400}}`))
			return
		}
		name := fixtureFile(r)
		body, err := os.ReadFile(filepath.Join("testdata", name))
		if err != nil {
			w.WriteHeader(http.StatusNotFound)
			_, _ = w.Write([]byte(`{"errors":[]}`))
			return
		}
		if name == "forbidden.json" {
			w.WriteHeader(http.StatusForbidden)
		} else if status, ok := fixtureStatus[name]; ok {
			w.WriteHeader(status)
		}
		_, _ = w.Write(body)
	}))
	t.Cleanup(srv.Close)
	return srv
}

func readFixture(t *testing.T, name string) []byte {
	t.Helper()
	body, err := os.ReadFile(filepath.Join("testdata", name))
	require.NoError(t, err)
	return body
}

func newFixtureClient(t *testing.T) *Client {
	t.Helper()
	client, err := NewClient(ClientOptions{Address: newFixtureServer(t).URL, Token: fixtureToken})
	require.NoError(t, err)
	return client
}
