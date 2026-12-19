// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"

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

// testAPIKeysUser connects to a test server standing in for Portainer and
// returns the user resource for account 3. The server answers the two calls a
// connection makes on connect, and hands GET /api/users/3/tokens to tokens.
func testAPIKeysUser(t *testing.T, tokens http.HandlerFunc) *mqlPortainerUser {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/api/system/status":
			_, _ = w.Write([]byte(`{"InstanceID":"test-instance","Version":"2.45.6"}`))
		case "/api/endpoints":
			_, _ = w.Write([]byte(`[]`))
		case "/api/users/3/tokens":
			assert.Equal(t, http.MethodGet, r.Method)
			tokens(w, r)
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(srv.Close)

	conn, err := connection.NewPortainerConnection(1, &inventory.Asset{}, &inventory.Config{
		Options:     map[string]string{connection.OptionAddress: srv.URL},
		Credentials: []*vault.Credential{{Type: vault.CredentialType_password, Secret: []byte("ptr_token")}},
	})
	require.NoError(t, err)

	return &mqlPortainerUser{
		MqlRuntime: &plugin.Runtime{Connection: conn, Resources: &syncx.Map[plugin.Resource]{}},
		Id:         plugin.TValue[int64]{Data: 3, State: plugin.StateIsSet},
	}
}

func TestApiKeys(t *testing.T) {
	t.Cleanup(func() { plugin.ReadFeatures([]byte(mql.Features{byte(mql.ResourceContext)})) })

	// Measured: Portainer CE 2.45.6, 2026-12-19. An administrator's API key
	// reading another administrator's keys, GET /api/users/2/tokens read with
	// curl, is answered with 403 and this body.
	refused := func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusForbidden)
		_, _ = w.Write([]byte(`{"message":"Permission denied to get user access tokens","details":"Unauthorized"}`))
	}

	t.Run("a refusal is Forbidden with structured errors on", func(t *testing.T) {
		plugin.ReadFeatures([]byte(mql.Features{byte(mql.StructuredErrors)}))
		u := testAPIKeysUser(t, refused)

		res, err := u.apiKeys()
		assert.Nil(t, res)
		require.Error(t, err)
		assert.True(t, errors.Is(err, llx.ErrForbidden), "want Forbidden, got %v", err)
	})

	t.Run("a refusal stays the v13 null with structured errors off", func(t *testing.T) {
		plugin.ReadFeatures([]byte(mql.Features{byte(mql.ResourceContext)}))
		u := testAPIKeysUser(t, refused)

		res, err := u.apiKeys()
		require.NoError(t, err)
		assert.Nil(t, res)
		assert.Equal(t, plugin.StateIsNull|plugin.StateIsSet, u.ApiKeys.State)
	})

	// Measured: Portainer CE 2.45.6, 2026-12-19. The status and body of
	// GET /api/users/1/tokens with an API key the server does not know, read
	// with curl. Synthetic: the key being rejected only after connect; the
	// connection checks the key first, so no scan showed this.
	t.Run("a rejected token is Unauthenticated", func(t *testing.T) {
		plugin.ReadFeatures([]byte(mql.Features{byte(mql.StructuredErrors)}))
		u := testAPIKeysUser(t, func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte(`{"message":"Invalid JWT token","details":"Unauthorized"}`))
		})

		_, err := u.apiKeys()
		require.Error(t, err)
		assert.Equal(t, llx.ErrorKind_ERROR_KIND_UNAUTHENTICATED, llx.KindOf(err), "got %v", err)
	})

	// Synthetic: a server failure is not a refusal and stays unclassified, with
	// the flag on or off; no target showed this.
	t.Run("a server error is returned unclassified", func(t *testing.T) {
		for _, f := range []mql.Feature{mql.ResourceContext, mql.StructuredErrors} {
			plugin.ReadFeatures([]byte(mql.Features{byte(f)}))
			u := testAPIKeysUser(t, func(w http.ResponseWriter, _ *http.Request) {
				w.WriteHeader(http.StatusInternalServerError)
				_, _ = w.Write([]byte(`{"message":"Unable to retrieve API keys"}`))
			})

			_, err := u.apiKeys()
			require.Error(t, err)
			assert.Equal(t, llx.ErrorKind_ERROR_KIND_UNSPECIFIED, llx.KindOf(err), "got %v", err)
		}
	})

	// Measured: Portainer CE 2.45.6, 2026-12-19. An administrator's API key
	// reading its own keys, GET /api/users/1/tokens read with curl; the digest
	// is replaced and the user id moved to 3. Synthetic: the second key; the
	// account held one.
	t.Run("lists the account's keys", func(t *testing.T) {
		plugin.ReadFeatures([]byte(mql.Features{byte(mql.StructuredErrors)}))
		u := testAPIKeysUser(t, func(w http.ResponseWriter, _ *http.Request) {
			_, _ = w.Write([]byte(`[
				{"id":1,"userId":3,"description":"cep-scan","prefix":"ptr_6+Z","digest":"redacted","dateCreated":1797669826,"lastUsed":1797669826},
				{"id":2,"userId":3,"description":"backup","prefix":"ptr_def","digest":"redacted","dateCreated":1797670000,"lastUsed":0}
			]`))
		})

		res, err := u.apiKeys()
		require.NoError(t, err)
		require.Len(t, res, 2)
		first := res[0].(*mqlPortainerApiKey)
		assert.Equal(t, int64(1), first.Id.Data)
		assert.Equal(t, "cep-scan", first.Description.Data)
		assert.Equal(t, "ptr_6+Z", first.Prefix.Data)
		assert.Equal(t, int64(3), first.cacheUserId)
		second := res[1].(*mqlPortainerApiKey)
		assert.Equal(t, int64(2), second.Id.Data)
		assert.Equal(t, "backup", second.Description.Data)
		assert.Equal(t, "portainer.apiKey/3/2", second.MqlID())
	})
}
