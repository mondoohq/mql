// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/inventory"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers-sdk/v1/vault"
	"go.mondoo.com/mql/providers/keycloak/connection"
	"go.mondoo.com/mql/utils/syncx"
)

// Synthetic: a server with the realms master and production, answering the
// token request and the realm reads the realm list walks.
func newRealmServer(t *testing.T) *httptest.Server {
	t.Helper()
	write := func(w http.ResponseWriter, v any) {
		w.Header().Set("Content-Type", "application/json")
		require.NoError(t, json.NewEncoder(w).Encode(v))
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/realms/master/protocol/openid-connect/token", func(w http.ResponseWriter, r *http.Request) {
		write(w, map[string]any{"access_token": "token", "expires_in": 300})
	})
	mux.HandleFunc("/admin/realms", func(w http.ResponseWriter, r *http.Request) {
		write(w, []map[string]any{{"id": "1", "realm": "master"}, {"id": "2", "realm": "production"}})
	})
	for _, name := range []string{"master", "production"} {
		mux.HandleFunc("/admin/realms/"+name, func(w http.ResponseWriter, r *http.Request) {
			write(w, map[string]any{"id": name, "realm": name})
		})
	}
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return srv
}

func realmNamesOf(t *testing.T, runtime *plugin.Runtime) []string {
	t.Helper()
	root, err := getKeycloak(runtime)
	require.NoError(t, err)
	realms := root.GetRealms()
	require.NoError(t, realms.Error)

	names := []string{}
	for _, it := range realms.Data {
		names = append(names, it.(*mqlKeycloakRealm).Name.Data)
	}
	return names
}

// A discovered realm asset shares the resource cache of the connection that
// discovered it. Its root must still list only its own realm, not the realm
// list cached during discovery.
func TestDiscoveredRealmAssetSeesOnlyItsRealm(t *testing.T) {
	srv := newRealmServer(t)

	conf := &inventory.Config{
		Id:      1,
		Type:    "keycloak",
		Options: map[string]string{"url": srv.URL, "username": "admin"},
		Credentials: []*vault.Credential{{
			Type:   vault.CredentialType_password,
			User:   "admin",
			Secret: []byte("secret"),
		}},
	}
	parentConn, err := connection.NewKeycloakConnection(1, &inventory.Asset{}, conf)
	require.NoError(t, err)

	cache := &syncx.Map[plugin.Resource]{}
	parent := &plugin.Runtime{Connection: parentConn, Resources: cache}
	assert.Equal(t, []string{"master", "production"}, realmNamesOf(t, parent))

	childConf := scopedConfig(parentConn, conf, "production")
	childConf.Id = 2
	childConf.Credentials = conf.Credentials
	childConn, err := connection.NewKeycloakConnection(2, &inventory.Asset{}, childConf)
	require.NoError(t, err)

	child := &plugin.Runtime{Connection: childConn, Resources: cache}
	assert.Equal(t, []string{"production"}, realmNamesOf(t, child))

	// The unscoped root stays as it was for the connection that discovered.
	assert.Equal(t, []string{"master", "production"}, realmNamesOf(t, parent))
}

func TestChainPEMKeepsTheOrderAndSkipsNil(t *testing.T) {
	// Synthetic: a leaf from a test TLS server, then the measured realm key
	// certificate standing in for an issuer.
	srv := httptest.NewTLSServer(http.NotFoundHandler())
	t.Cleanup(srv.Close)

	der, err := base64.StdEncoding.DecodeString(measuredRealmKeyCertificate)
	require.NoError(t, err)
	issuer, err := x509.ParseCertificate(der)
	require.NoError(t, err)

	certs := decodeBundle(t, chainPEM([]*x509.Certificate{srv.Certificate(), nil, issuer}))
	require.Len(t, certs, 2)
	assert.Equal(t, srv.Certificate().Raw, certs[0].Raw)
	assert.Equal(t, "certs", certs[1].Subject.CommonName)

	assert.Empty(t, chainPEM(nil))
}

// recordedRealm replays the admin API answers in testdata/shop.json. Measured:
// Keycloak 26.8.3, 2026-12-21. The list of users is cut to four accounts, and
// clients and users to a few keys. In the realm "shop":
//
//   - the group admins maps realm-management's realm-admin, and holds user002
//   - its nested group ops maps nothing, and holds user004
//   - user006 holds a realm role named admin that grants nothing
//   - every user is in the group staff, which maps the realm role writer
//
// change edits the answers before they are served.
func recordedRealm(t *testing.T, change func(path string, answer any)) *mqlKeycloakRealm {
	t.Helper()
	data, err := os.ReadFile("testdata/shop.json")
	require.NoError(t, err)
	answers := map[string]any{}
	require.NoError(t, json.Unmarshal(data, &answers))
	if change != nil {
		for path, answer := range answers {
			change(path, answer)
		}
	}

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/realms/master/protocol/openid-connect/token" {
			_, _ = w.Write([]byte(`{"access_token": "token", "expires_in": 300}`))
			return
		}
		path := strings.TrimPrefix(r.URL.Path, "/admin/realms/shop/")
		if groupPath, ok := strings.CutPrefix(path, "group-by-path"); ok {
			for key, answer := range answers {
				if group, ok := answer.(map[string]any); ok && strings.HasPrefix(key, "groups/") && group["path"] == groupPath {
					path = key
				}
			}
		}
		answer, ok := answers[path]
		if !ok {
			http.NotFound(w, r)
			return
		}
		_ = json.NewEncoder(w).Encode(answer)
	}))
	t.Cleanup(srv.Close)

	conn, err := connection.NewKeycloakConnection(1, &inventory.Asset{}, &inventory.Config{
		Type:        "keycloak",
		Options:     map[string]string{"url": srv.URL},
		Credentials: []*vault.Credential{{Type: vault.CredentialType_password, User: "admin", Secret: []byte("secret")}},
	})
	require.NoError(t, err)
	runtime := &plugin.Runtime{Connection: conn, Resources: &syncx.Map[plugin.Resource]{}}
	realm, err := newKeycloakRealm(runtime, &realmRecord{ID: "r-1", Realm: "shop"})
	require.NoError(t, err)
	return realm
}

func recordedUsers(t *testing.T, realm *mqlKeycloakRealm) map[string]*mqlKeycloakUser {
	t.Helper()
	users := realm.GetUsers()
	require.NoError(t, users.Error)
	res := map[string]*mqlKeycloakUser{}
	for _, it := range users.Data {
		user := it.(*mqlKeycloakUser)
		res[user.Username.Data] = user
	}
	return res
}

// Synthetic: the server info as ServerInfoAdminResource of Keycloak writes it
// for an account with and without the right to manage its realm; no server was
// asked.
func TestServerVersion(t *testing.T) {
	read := func(t *testing.T, status int, body string) *plugin.TValue[string] {
		t.Helper()
		mux := http.NewServeMux()
		mux.HandleFunc("/realms/master/protocol/openid-connect/token", func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"access_token":"token","expires_in":300}`))
		})
		mux.HandleFunc("/admin/serverinfo", func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(status)
			_, _ = w.Write([]byte(body))
		})
		srv := httptest.NewServer(mux)
		t.Cleanup(srv.Close)
		conn, err := connection.NewKeycloakConnection(1, &inventory.Asset{}, &inventory.Config{
			Options:     map[string]string{"url": srv.URL, "username": "admin"},
			Credentials: []*vault.Credential{{Type: vault.CredentialType_password, User: "admin", Secret: []byte("secret")}},
		})
		require.NoError(t, err)
		root, err := getKeycloak(&plugin.Runtime{Connection: conn, Resources: &syncx.Map[plugin.Resource]{}})
		require.NoError(t, err)
		return root.GetServerVersion()
	}
	t.Cleanup(func() { plugin.ReadFeatures([]byte(mql.Features{byte(mql.ResourceContext)})) })
	plugin.ReadFeatures([]byte(mql.Features{byte(mql.ResourceContext)}))

	v := read(t, http.StatusOK, `{"systemInfo":{"version":"26.4.0"}}`)
	require.NoError(t, v.Error)
	assert.Equal(t, "26.4.0", v.Data)

	v = read(t, http.StatusOK, `{"providers":{}}`)
	require.NoError(t, v.Error)
	assert.True(t, v.IsNull(), "an account that may not read it")

	v = read(t, http.StatusForbidden, `{"error":"HTTP 403 Forbidden"}`)
	require.NoError(t, v.Error)
	assert.True(t, v.IsNull())

	assert.Error(t, read(t, http.StatusInternalServerError, `{}`).Error)

	plugin.ReadFeatures([]byte(mql.Features{byte(mql.StructuredErrors)}))
	assert.ErrorIs(t, read(t, http.StatusForbidden, `{}`).Error, llx.ErrForbidden)
}
