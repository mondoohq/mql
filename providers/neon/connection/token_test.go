// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package connection

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Measured: the key set (access_token, expires_at as an integer of Unix
// milliseconds, expires_in, id_token, refresh_token, scope, token_type,
// user_id) of the credentials.json neonctl wrote on macOS after `neonctl
// auth`, read 2026-12-20. All values are made up.
const neonctlCredentialsJSON = `{"access_token":"neon_oauth_access","expires_in":3599,"id_token":"x","refresh_token":"neon_oauth_refresh","scope":"openid offline offline_access urn:neoncloud:projects:read","token_type":"bearer","expires_at":1767225600000,"user_id":"00000000-0000-0000-0000-000000000000"}`

// 2026-01-01T00:00:00Z, the expires_at above.
var credentialsExpireAt = time.UnixMilli(1767225600000)

func writeCredentials(t *testing.T, content string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "neonctl", neonctlCredentialsFile)
	require.NoError(t, os.MkdirAll(filepath.Dir(path), 0o700))
	require.NoError(t, os.WriteFile(path, []byte(content), 0o600))
	return path
}

func sources(env map[string]string, path string, now time.Time) tokenSources {
	return tokenSources{
		getenv:          func(k string) string { return env[k] },
		credentialsPath: func() string { return path },
		now:             func() time.Time { return now },
	}
}

func TestResolveTokenPrecedence(t *testing.T) {
	creds := writeCredentials(t, neonctlCredentialsJSON)
	before := credentialsExpireAt.Add(-time.Minute)
	all := map[string]string{
		EnvAPIKey:          "env_api_key",
		EnvTokenDeprecated: "env_token",
	}

	tok, err := sources(all, creds, before).resolve("flag_token")
	require.NoError(t, err)
	assert.Equal(t, "flag_token", tok)

	tok, err = sources(all, creds, before).resolve("")
	require.NoError(t, err)
	assert.Equal(t, "env_api_key", tok)

	tok, err = sources(map[string]string{EnvTokenDeprecated: "env_token"}, creds, before).resolve("")
	require.NoError(t, err)
	assert.Equal(t, "env_token", tok)

	tok, err = sources(nil, creds, before).resolve("")
	require.NoError(t, err)
	assert.Equal(t, "neon_oauth_access", tok)

	// A token given outright wins over an expired CLI login.
	tok, err = sources(nil, creds, credentialsExpireAt.Add(time.Hour)).resolve("flag_token")
	require.NoError(t, err)
	assert.Equal(t, "flag_token", tok)
}

func TestResolveTokenNeonctlExpiry(t *testing.T) {
	creds := writeCredentials(t, neonctlCredentialsJSON)

	_, err := sources(nil, creds, credentialsExpireAt).resolve("")
	assert.ErrorContains(t, err, "has expired (run `neon auth`")

	_, err = sources(nil, creds, credentialsExpireAt.Add(time.Hour)).resolve("")
	assert.ErrorContains(t, err, "has expired")
}

// Synthetic: no CLI login, a login with no access token or no expiry, and a
// malformed file; no target showed these.
func TestResolveTokenNeonctlEdgeCases(t *testing.T) {
	now := credentialsExpireAt.Add(-time.Minute)
	missing := filepath.Join(t.TempDir(), "neonctl", neonctlCredentialsFile)

	tok, err := sources(nil, missing, now).resolve("")
	require.NoError(t, err)
	assert.Empty(t, tok)

	tok, err = sources(nil, "", now).resolve("")
	require.NoError(t, err)
	assert.Empty(t, tok)

	noToken := writeCredentials(t, `{"expires_at":1767225600000}`)
	_, err = sources(nil, noToken, now).resolve("")
	assert.ErrorContains(t, err, "have no access token")

	noExpiry := writeCredentials(t, `{"access_token":"neon_oauth_access"}`)
	_, err = sources(nil, noExpiry, now).resolve("")
	assert.ErrorContains(t, err, "has expired")

	bad := writeCredentials(t, `{"access_token":`)
	_, err = sources(nil, bad, now).resolve("")
	assert.ErrorContains(t, err, "cannot parse Neon CLI credentials")
}

func TestNeonctlCredentialsPath(t *testing.T) {
	xdg := t.TempDir()
	t.Setenv("XDG_CONFIG_HOME", xdg)
	assert.Equal(t, filepath.Join(xdg, "neonctl", "credentials.json"), neonctlCredentialsPath())

	t.Setenv("XDG_CONFIG_HOME", "")
	home, err := os.UserHomeDir()
	require.NoError(t, err)
	assert.Equal(t, filepath.Join(home, ".config", "neonctl", "credentials.json"), neonctlCredentialsPath())
}
