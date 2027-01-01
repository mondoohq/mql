// Copyright Mondoo, Inc. 2024, 2027
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"fmt"
	"net/http"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/llx"
)

func TestOauthAuthorizationsNeverCarryTokens(t *testing.T) {
	env := setupTestEnv(t)
	// Synthetic: from https://devcenter.heroku.com/articles/platform-api-reference#oauth-authorization-list
	env.serveJSON("GET /oauth/authorizations", `[
	 {"access_token":{"expires_in":2592000,"id":"tok-1","token":"HRKU-secret-access"},
	  "client":{"id":"client-own","name":"own-ci","redirect_uri":"https://ci.example.com/callback"},
	  "created_at":"2015-01-01T12:00:00Z","description":"CI","grant":{"code":"secret-grant","expires_in":300,"id":"g-1"},
	  "id":"auth-1","refresh_token":{"expires_in":null,"id":"rt-1","token":"secret-refresh"},
	  "scope":["global"],"session":null,"updated_at":"2015-01-01T12:00:00Z",
	  "user":{"email":"owner@example.com","full_name":"Owner","id":"acc-1"}},
	 {"access_token":{"expires_in":null,"id":"tok-2","token":"HRKU-secret-2"},
	  "client":{"id":"client-3p","name":"third-party","redirect_uri":"https://3p.example.com/cb"},
	  "created_at":"2016-01-01T12:00:00Z","description":"","grant":null,"id":"auth-2","refresh_token":null,
	  "scope":["read","identity"],"session":null,"updated_at":"2016-01-01T12:00:00Z",
	  "user":{"email":"owner@example.com","full_name":null,"id":"acc-1"}},
	 {"access_token":null,"client":null,"created_at":"2017-01-01T12:00:00Z","description":"direct",
	  "grant":null,"id":"auth-3","refresh_token":null,"scope":["global"],"session":null,
	  "updated_at":"2017-01-01T12:00:00Z","user":{"email":"owner@example.com","full_name":null,"id":"acc-1"}}
	]`)
	// Synthetic: from https://devcenter.heroku.com/articles/platform-api-reference#oauth-client-list
	env.serveJSON("GET /oauth/clients", `[
	 {"created_at":"2015-01-01T12:00:00Z","id":"client-own","ignores_delinquent":false,"name":"own-ci",
	  "redirect_uri":"https://ci.example.com/callback","secret":"client-secret-value","updated_at":"2015-01-01T12:00:00Z"}
	]`)

	root := env.root(t)
	auths := root.GetOauthAuthorizations()
	require.NoError(t, auths.Error)
	require.Len(t, auths.Data, 3)

	a1 := auths.Data[0].(*mqlHerokuOauthAuthorization)
	// expires_in counts from when the list was read.
	assert.WithinDuration(t, time.Now().Add(2592000*time.Second), *a1.AccessTokenExpiresAt.Data, 5*time.Second)
	assert.Equal(t, []any{"global"}, a1.Scopes.Data)
	own := a1.GetClient()
	require.NoError(t, own.Error)
	assert.Same(t, root.GetOauthClients().Data[0], own.Data)
	assert.False(t, own.Data.IgnoresDelinquent.Data)
	assert.Equal(t, "https", own.Data.RedirectUrlScheme.Data)
	assert.Equal(t, "ci.example.com", own.Data.RedirectUrlHost.Data)

	a2 := auths.Data[1].(*mqlHerokuOauthAuthorization)
	assert.True(t, a2.AccessTokenExpiresAt.IsNull())
	thirdParty := a2.GetClient()
	require.NoError(t, thirdParty.Error)
	assert.Equal(t, "third-party", thirdParty.Data.Name.Data)
	assert.True(t, thirdParty.Data.IgnoresDelinquent.IsNull())
	assert.Equal(t, "3p.example.com", thirdParty.Data.RedirectUrlHost.Data)

	a3 := auths.Data[2].(*mqlHerokuOauthAuthorization)
	direct := a3.GetClient()
	require.NoError(t, direct.Error)
	assert.True(t, direct.IsNull())

	// No token, grant code or client secret is held by any resource.
	for _, x := range append(auths.Data, root.GetOauthClients().Data...) {
		assert.NotContains(t, fmt.Sprintf("%+v", x), "secret")
	}
}

// Synthetic: a key that may not list its OAuth clients; no target showed this.
func TestOauthAuthorizationClientListRefused(t *testing.T) {
	env := setupTestEnv(t)
	env.serveError("GET /oauth/clients", http.StatusForbidden, "forbidden")

	auth := &mqlHerokuOauthAuthorization{MqlRuntime: env.Runtime}
	auth.clientID, auth.clientName = "client-1", "ci"
	c := auth.GetClient()
	require.NoError(t, c.Error)
	assert.Equal(t, "ci", c.Data.Name.Data)
	assert.ErrorIs(t, c.Data.GetIgnoresDelinquent().Error, llx.ErrForbidden)
	assert.ErrorIs(t, c.Data.GetCreatedAt().Error, llx.ErrForbidden)
	assert.ErrorIs(t, c.Data.GetUpdatedAt().Error, llx.ErrForbidden)
}
