// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/providers-sdk/v1/inventory"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers-sdk/v1/vault"
	"go.mondoo.com/mql/providers/keycloak/connection"
	"go.mondoo.com/mql/utils/syncx"
)

// usersServer serves the endpoints realm.users reads. The user list answers
// the way Keycloak's UsersResource does when no search parameter is given: it
// leaves service accounts out.
type usersServer struct {
	// listIncludesServiceAccount makes the user list return the service
	// account as well, to cover a server that does not leave it out.
	listIncludesServiceAccount bool
	// clientsForbidden answers the client list with 403.
	clientsForbidden bool

	disabledClientReads atomic.Int32
}

var (
	humanUser   = map[string]any{"id": "u-1", "username": "alice", "enabled": true}
	serviceUser = map[string]any{"id": "u-2", "username": "service-account-scanner", "enabled": true, "serviceAccountClientId": "scanner"}
)

func (s *usersServer) start(t *testing.T) *httptest.Server {
	t.Helper()
	write := func(w http.ResponseWriter, v any) {
		w.Header().Set("Content-Type", "application/json")
		require.NoError(t, json.NewEncoder(w).Encode(v))
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/realms/master/protocol/openid-connect/token", func(w http.ResponseWriter, r *http.Request) {
		write(w, map[string]any{"access_token": "token", "expires_in": 300})
	})
	mux.HandleFunc("/admin/realms/acme/users", func(w http.ResponseWriter, r *http.Request) {
		users := []map[string]any{humanUser}
		if s.listIncludesServiceAccount {
			users = append(users, serviceUser)
		}
		write(w, users)
	})
	mux.HandleFunc("/admin/realms/acme/clients", func(w http.ResponseWriter, r *http.Request) {
		if s.clientsForbidden {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		write(w, []map[string]any{
			{"id": "c-1", "clientId": "scanner", "serviceAccountsEnabled": true},
			{"id": "c-2", "clientId": "web", "serviceAccountsEnabled": false},
		})
	})
	mux.HandleFunc("/admin/realms/acme/clients/c-1/service-account-user", func(w http.ResponseWriter, r *http.Request) {
		write(w, serviceUser)
	})
	mux.HandleFunc("/admin/realms/acme/clients/c-2/service-account-user", func(w http.ResponseWriter, r *http.Request) {
		s.disabledClientReads.Add(1)
		w.WriteHeader(http.StatusNotFound)
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return srv
}

func realmUsers(t *testing.T, srv *httptest.Server) map[string]*mqlKeycloakUser {
	t.Helper()
	conf := &inventory.Config{
		Type:    "keycloak",
		Options: map[string]string{"url": srv.URL},
		Credentials: []*vault.Credential{{
			Type:   vault.CredentialType_password,
			User:   "admin",
			Secret: []byte("secret"),
		}},
	}
	conn, err := connection.NewKeycloakConnection(1, &inventory.Asset{}, conf)
	require.NoError(t, err)
	runtime := &plugin.Runtime{Connection: conn, Resources: &syncx.Map[plugin.Resource]{}}

	realm, err := newKeycloakRealm(runtime, &realmRecord{ID: "r-1", Realm: "acme"})
	require.NoError(t, err)

	users := realm.GetUsers()
	require.NoError(t, users.Error)

	res := map[string]*mqlKeycloakUser{}
	for _, it := range users.Data {
		user := it.(*mqlKeycloakUser)
		_, dup := res[user.Username.Data]
		require.False(t, dup, "user %s listed twice", user.Username.Data)
		res[user.Username.Data] = user
	}
	return res
}

func TestRealmUsersIncludesServiceAccounts(t *testing.T) {
	s := &usersServer{}
	users := realmUsers(t, s.start(t))

	require.Len(t, users, 2)
	assert.False(t, users["alice"].IsServiceAccount.Data)
	assert.True(t, users["service-account-scanner"].IsServiceAccount.Data)
	assert.Equal(t, "scanner", users["service-account-scanner"].ServiceAccountClientId.Data)
	// A client without service accounts has no account to read.
	assert.Zero(t, s.disabledClientReads.Load())
}

func TestRealmUsersListsAServiceAccountOnce(t *testing.T) {
	s := &usersServer{listIncludesServiceAccount: true}
	users := realmUsers(t, s.start(t))

	require.Len(t, users, 2)
	assert.True(t, users["service-account-scanner"].IsServiceAccount.Data)
}

func TestRealmUsersWithoutClientAccess(t *testing.T) {
	s := &usersServer{clientsForbidden: true}
	users := realmUsers(t, s.start(t))

	require.Len(t, users, 1)
	assert.Contains(t, users, "alice")
}
