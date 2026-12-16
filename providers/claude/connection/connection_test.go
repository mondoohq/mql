// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package connection

import (
	"net/http"
	"net/http/httptest"
	"os"
	"testing"
	"time"

	"github.com/anthropics/anthropic-sdk-go/v2"
	"github.com/anthropics/anthropic-sdk-go/v2/config"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/providers-sdk/v1/inventory"
	"go.mondoo.com/mql/providers-sdk/v1/vault"
)

// clearClaudeEnv keeps ambient credentials out of a connection under test.
// The empty config directory hides the profiles that `ant auth login` wrote
// on this machine.
func clearClaudeEnv(t *testing.T) {
	t.Helper()
	for _, v := range []string{
		"ANTHROPIC_API_KEY", "ANTHROPIC_ADMIN_API_KEY", "ANTHROPIC_AUTH_TOKEN",
		"ANTHROPIC_PROFILE", "ANTHROPIC_FEDERATION_RULE_ID", "ANTHROPIC_BASE_URL",
	} {
		t.Setenv(v, "")
	}
	t.Setenv("ANTHROPIC_CONFIG_DIR", t.TempDir())
}

// newTestConnection builds a connection whose best-effort organization
// lookup goes to an unreachable host instead of the real API.
func newTestConnection(conf *inventory.Config) (*ClaudeConnection, error) {
	return newClaudeConnection(0, &inventory.Asset{}, conf, "http://127.0.0.1:1")
}

func TestAdminCredentialPrefersTheAuthToken(t *testing.T) {
	c := &ClaudeConnection{adminToken: "admin-key-placeholder", adminAuthToken: "oauth-placeholder", host: "http://127.0.0.1:1"}
	client := c.AdminClient()
	require.NotNil(t, client)
	assert.Equal(t, "oauth-placeholder", client.authToken)
	assert.Empty(t, client.apiKey)
	assert.True(t, c.HasAdminCredential())
	assert.NotNil(t, c.AdminRequestOption())

	keyOnly := &ClaudeConnection{adminToken: "admin-key-placeholder"}
	require.NotNil(t, keyOnly.AdminClient())
	assert.Equal(t, "admin-key-placeholder", keyOnly.AdminClient().apiKey)
	assert.Empty(t, keyOnly.AdminClient().authToken)

	none := &ClaudeConnection{}
	assert.Nil(t, none.AdminClient())
	assert.Nil(t, none.AdminRequestOption())
	assert.False(t, none.HasAdminCredential())
}

func TestAuthTokensAreReadFromTaggedCredentials(t *testing.T) {
	clearClaudeEnv(t)
	conf := &inventory.Config{
		Options: map[string]string{},
		Credentials: []*vault.Credential{
			vault.NewPasswordCredential(AdminAuthTokenOption, "oauth-admin-placeholder"),
			vault.NewPasswordCredential(AuthTokenOption, "oauth-dev-placeholder"),
		},
	}
	c, err := newTestConnection(conf)
	require.NoError(t, err)
	assert.Equal(t, "oauth-admin-placeholder", c.AdminAuthToken())
	assert.Empty(t, c.AdminToken(), "the OAuth token is not an admin key")
}

func TestAnAdminAuthTokenAloneIsEnoughCredential(t *testing.T) {
	clearClaudeEnv(t)
	_, err := newTestConnection(&inventory.Config{Options: map[string]string{AdminAuthTokenOption: "oauth-admin-placeholder"}})
	assert.NoError(t, err)

	_, err = newTestConnection(&inventory.Config{Options: map[string]string{}})
	assert.ErrorContains(t, err, "no credentials provided")
}

func TestAnAntLoginProfileAloneIsEnoughCredential(t *testing.T) {
	var authorization string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		authorization = r.Header.Get("Authorization")
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"data":[],"has_more":false}`))
	}))
	defer srv.Close()

	clearClaudeEnv(t)
	// The SDK falls back to the active profile only when ANTHROPIC_PROFILE is
	// unset. An empty value names no profile.
	require.NoError(t, os.Unsetenv("ANTHROPIC_PROFILE"))
	dir := os.Getenv("ANTHROPIC_CONFIG_DIR")
	require.NoError(t, config.SaveProfile(dir, "default", &config.Config{
		BaseURL:            srv.URL,
		AuthenticationInfo: config.NewUserOAuthAuthentication("client-placeholder"),
	}))
	expiresAt := time.Date(2099, 1, 1, 0, 0, 0, 0, time.UTC)
	require.NoError(t, config.WriteCredentials(config.ProfileCredentialsPath(dir, "default"), config.Credentials{
		AccessToken:  "oat-placeholder",
		RefreshToken: "refresh-placeholder",
		ExpiresAt:    &expiresAt,
	}))

	c, err := newTestConnection(&inventory.Config{Options: map[string]string{}})
	require.NoError(t, err)
	_, err = c.Client().Models.List(t.Context(), anthropic.ModelListParams{})
	require.NoError(t, err)
	assert.Equal(t, "Bearer oat-placeholder", authorization)
}
