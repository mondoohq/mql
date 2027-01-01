// Copyright Mondoo, Inc. 2024, 2027
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"errors"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers/heroku/connection"
)

// Synthetic: an OAuth token without the identity scope; no target showed this.
// Heroku's read scope excludes account information, so a refused account read
// names identity, not read.
func TestAccountRefusedNamesIdentityScope(t *testing.T) {
	env := setupTestEnv(t)
	env.serveError("GET /account", 403, "forbidden")

	_, err := NewResource(env.Runtime, "heroku.account", nil)
	require.Error(t, err)
	var lerr *llx.Error
	require.True(t, errors.As(err, &lerr))
	assert.Equal(t, llx.ErrorKind_ERROR_KIND_FORBIDDEN, llx.KindOf(err))
	assert.Equal(t, []string{connection.ScopeIdentity}, lerr.Permissions)
}

func TestIdentityProviderDict(t *testing.T) {
	// Synthetic: a non-federated account has no identity provider, which reads null.
	assert.Nil(t, identityProviderDict("", "", "", "", ""))
	// Synthetic: from https://devcenter.heroku.com/articles/platform-api-reference#account-info
	assert.Equal(t, map[string]any{
		"id":        "01234567-89ab-cdef-0123-456789abcdef",
		"name":      "acme-sso",
		"ownerId":   "11234567-89ab-cdef-0123-456789abcdef",
		"ownerName": "acme",
		"ownerType": "team",
	}, identityProviderDict("01234567-89ab-cdef-0123-456789abcdef", "acme-sso", "11234567-89ab-cdef-0123-456789abcdef", "acme", "team"))
}

func TestAccountInit(t *testing.T) {
	env := setupTestEnv(t)
	// Synthetic: from https://devcenter.heroku.com/articles/platform-api-reference#account-info
	env.serveJSON("GET /account", `{"allow_tracking":true,"beta":false,"created_at":"2012-01-01T12:00:00Z",
	  "email":"owner@example.com","federated":true,"id":"acc-1",
	  "identity_provider":{"id":"idp-1","name":"acme-sso","organization":{"name":"acme"},"owner":{"id":"team-1","name":"acme","type":"team"},"team":{"name":"acme"}},
	  "last_login":"2026-11-01T08:00:00Z","name":"Owner","sms_number":"+1 ***-***-1234","suspended_at":null,"delinquent_at":null,
	  "two_factor_authentication":false,"updated_at":"2026-11-01T08:00:00Z","verified":true,
	  "country_of_residence":"United States","default_organization":{"id":"team-1","name":"acme"},"default_team":{"id":"team-1","name":"acme"}}`)
	env.serveJSON("GET /teams", teamsJSON)
	// Synthetic: from https://devcenter.heroku.com/articles/platform-api-reference#account-feature-list
	env.serveJSON("GET /account/features", `[{"created_at":"2012-01-01T12:00:00Z","description":"Causes account to example rake.",
	  "doc_url":"http://devcenter.heroku.com/articles/example","enabled":true,"id":"f-1","name":"name","state":"public",
	  "updated_at":"2012-01-01T12:00:00Z","display_name":"Example","feedback_email":"feedback@heroku.com"}]`)

	res, err := NewResource(env.Runtime, "heroku.account", nil)
	require.NoError(t, err)
	acc := res.(*mqlHerokuAccount)
	assert.Equal(t, "owner@example.com", acc.Email.Data)
	assert.False(t, acc.TwoFactorEnabled.Data)
	assert.True(t, acc.Federated.Data)
	assert.Equal(t, "team", acc.IdentityProvider.Data.(map[string]any)["ownerType"])
	assert.Equal(t, 2026, acc.LastLoginAt.Data.Year())
	assert.True(t, acc.SuspendedAt.IsNull())

	team := acc.GetDefaultTeam()
	require.NoError(t, team.Error)
	assert.Equal(t, "acme", team.Data.Name.Data)

	features := acc.GetFeatures()
	require.NoError(t, features.Error)
	require.Len(t, features.Data, 1)
	assert.True(t, features.Data[0].(*mqlHerokuAccountFeature).Enabled.Data)
}
