// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package connection

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Synthetic: the layout `exo config add` writes (cmd/config/config.go in
// github.com/exoscale/cli); no exo CLI login was available to measure.
const exoTwoAccounts = `defaultAccount = "prod"

[[accounts]]
  defaultZone = "ch-gva-2"
  key = "prod-key"
  name = "prod"
  secret = "prod-secret"

[[accounts]]
  defaultZone = "de-fra-1"
  key = "staging-key"
  name = "staging"
  secret = "staging-secret"
`

func writeExoConfig(t *testing.T, content string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "exoscale.toml")
	require.NoError(t, os.WriteFile(path, []byte(content), 0o600))
	return path
}

func testSources(env map[string]string, paths ...string) credentialSources {
	return credentialSources{
		getenv:      func(k string) string { return env[k] },
		configPaths: func(func(string) string) []string { return paths },
	}
}

func TestResolveCredentialsPrecedence(t *testing.T) {
	cfg := writeExoConfig(t, exoTwoAccounts)
	env := map[string]string{
		EXOSCALE_API_KEY_VAR:       "env-key",
		EXOSCALE_API_SECRET_VAR:    "env-secret",
		EXOSCALE_LEGACY_KEY_VAR:    "legacy-key",
		EXOSCALE_LEGACY_SECRET_VAR: "legacy-secret",
	}

	// Synthetic: the flags win over every other source.
	key, secret, err := testSources(env, cfg).resolve("flag-key", "flag-secret", "")
	require.NoError(t, err)
	assert.Equal(t, "flag-key", key)
	assert.Equal(t, "flag-secret", secret)

	// Synthetic: a key flag alone keeps the secret from the environment.
	key, secret, err = testSources(env, cfg).resolve("flag-key", "", "")
	require.NoError(t, err)
	assert.Equal(t, "flag-key", key)
	assert.Equal(t, "env-secret", secret)

	// Synthetic: EXOSCALE_API_* wins over EXOSCALE_* and the exo config.
	key, secret, err = testSources(env, cfg).resolve("", "", "staging")
	require.NoError(t, err)
	assert.Equal(t, "env-key", key)
	assert.Equal(t, "env-secret", secret)

	// Synthetic: the legacy names win over the exo config.
	delete(env, EXOSCALE_API_KEY_VAR)
	delete(env, EXOSCALE_API_SECRET_VAR)
	key, secret, err = testSources(env, cfg).resolve("", "", "")
	require.NoError(t, err)
	assert.Equal(t, "legacy-key", key)
	assert.Equal(t, "legacy-secret", secret)

	// Synthetic: with no flag or environment, the default exo account.
	key, secret, err = testSources(map[string]string{}, cfg).resolve("", "", "")
	require.NoError(t, err)
	assert.Equal(t, "prod-key", key)
	assert.Equal(t, "prod-secret", secret)
}

func TestResolveCredentialsAccountSelection(t *testing.T) {
	cfg := writeExoConfig(t, exoTwoAccounts)

	// Synthetic: EXOSCALE_ACCOUNT selects an account, as it does for exo.
	key, secret, err := testSources(map[string]string{EXOSCALE_ACCOUNT_VAR: "staging"}, cfg).resolve("", "", "")
	require.NoError(t, err)
	assert.Equal(t, "staging-key", key)
	assert.Equal(t, "staging-secret", secret)

	// Synthetic: --account wins over EXOSCALE_ACCOUNT.
	key, _, err = testSources(map[string]string{EXOSCALE_ACCOUNT_VAR: "staging"}, cfg).resolve("", "", "prod")
	require.NoError(t, err)
	assert.Equal(t, "prod-key", key)

	// Synthetic: a named account that is missing never falls back to the default.
	_, _, err = testSources(map[string]string{}, cfg).resolve("", "", "dev")
	require.Error(t, err)
	assert.Contains(t, err.Error(), `"dev" not found`)
}

func TestResolveCredentialsFirstConfigWins(t *testing.T) {
	// Synthetic: the first exoscale.toml that exists is the one read.
	missing := filepath.Join(t.TempDir(), "exoscale.toml")
	second := writeExoConfig(t, `defaultAccount = "b"
[[accounts]]
name = "b"
key = "b-key"
secret = "b-secret"
`)
	third := writeExoConfig(t, exoTwoAccounts)
	key, _, err := testSources(map[string]string{}, missing, second, third).resolve("", "", "")
	require.NoError(t, err)
	assert.Equal(t, "b-key", key)
}

func TestResolveCredentialsExplicitConfigPath(t *testing.T) {
	cfg := writeExoConfig(t, exoTwoAccounts)
	other := writeExoConfig(t, `defaultAccount = "other"
[[accounts]]
name = "other"
key = "other-key"
secret = "other-secret"
`)

	// Synthetic: EXOSCALE_CONFIG replaces the search paths.
	key, _, err := testSources(map[string]string{EXOSCALE_CONFIG_VAR: other}, cfg).resolve("", "", "")
	require.NoError(t, err)
	assert.Equal(t, "other-key", key)

	// Synthetic: an EXOSCALE_CONFIG that does not exist is an error, not a
	// fallback to the default paths.
	_, _, err = testSources(map[string]string{EXOSCALE_CONFIG_VAR: filepath.Join(t.TempDir(), "nope.toml")}, cfg).resolve("", "", "")
	require.Error(t, err)
}

func TestResolveCredentialsNoConfig(t *testing.T) {
	missing := filepath.Join(t.TempDir(), "exoscale.toml")

	// Synthetic: nothing configured anywhere.
	key, secret, err := testSources(map[string]string{}, missing).resolve("", "", "")
	require.NoError(t, err)
	assert.Empty(t, key)
	assert.Empty(t, secret)

	// Synthetic: an account named with no exo config is an error.
	_, _, err = testSources(map[string]string{}, missing).resolve("", "", "prod")
	require.Error(t, err)
}

func TestResolveCredentialsAccountErrors(t *testing.T) {
	tests := []struct {
		name    string
		config  string
		account string
		want    string
	}{
		{
			// Synthetic: exo refuses to pick an account without a default.
			name: "no default account",
			config: `[[accounts]]
name = "prod"
key = "prod-key"
secret = "prod-secret"
`,
			want: "no default account",
		},
		{
			// Synthetic: the secret comes from a command mql does not run.
			name: "secret command",
			config: `defaultAccount = "prod"
[[accounts]]
name = "prod"
key = "prod-key"
secretCommand = ["pass", "show", "exoscale"]
`,
			want: "secretCommand",
		},
		{
			// Synthetic: an account without a secret.
			name: "no secret",
			config: `defaultAccount = "prod"
[[accounts]]
name = "prod"
key = "prod-key"
`,
			want: "no API key and secret",
		},
		{
			// Synthetic: credentials for another API host must not reach
			// the production API.
			name: "foreign endpoint",
			config: `defaultAccount = "prod"
[[accounts]]
name = "prod"
key = "prod-key"
secret = "prod-secret"
endpoint = "https://exoscale-proxy.example.com/v2"
`,
			want: "API endpoint",
		},
		{
			// Synthetic: a pre-production environment.
			name: "foreign environment",
			config: `defaultAccount = "prod"
[[accounts]]
name = "prod"
key = "prod-key"
secret = "prod-secret"
environment = "ppapi"
`,
			want: "API environment",
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			cfg := writeExoConfig(t, tc.config)
			key, secret, err := testSources(map[string]string{}, cfg).resolve("", "", tc.account)
			require.Error(t, err)
			assert.Contains(t, err.Error(), tc.want)
			assert.Empty(t, key)
			assert.Empty(t, secret)
		})
	}
}

func TestResolveCredentialsProductionEndpointAndKeyCase(t *testing.T) {
	// Synthetic: lower-cased keys (exo reads them case-insensitively) and a
	// production zone endpoint with the default environment.
	cfg := writeExoConfig(t, `defaultaccount = "prod"
[[accounts]]
name = "prod"
key = "prod-key"
secret = "prod-secret"
endpoint = "https://api-de-fra-1.exoscale.com/v2"
environment = "api"
`)
	key, secret, err := testSources(map[string]string{}, cfg).resolve("", "", "")
	require.NoError(t, err)
	assert.Equal(t, "prod-key", key)
	assert.Equal(t, "prod-secret", secret)
}

func TestIsExoscaleProductionEndpoint(t *testing.T) {
	// Synthetic: endpoint shapes; v3.ZoneEndpoints lists the real ones.
	for endpoint, want := range map[string]bool{
		"https://api-ch-gva-2.exoscale.com/v2":       true,
		"https://api.exoscale.com/v2":                true,
		"https://API-AT-VIE-1.exoscale.com/v2":       true,
		"http://api-ch-gva-2.exoscale.com/v2":        false,
		"https://ppapi-ch-gva-2.exoscale.com/v2":     false,
		"https://api-ch-gva-2.exoscale.com.evil.com": false,
		"https://api-x.evil.exoscale.com/v2":         false,
		"https://evil.com/api-ch-gva-2.exoscale.com": false,
		"https://api-ch-gva-2.exoscale.com:8443/v2":  false,
		"https://user@api-ch-gva-2.exoscale.com/v2":  false,
		"https://api-.exoscale.com/v2":               false,
		"api-ch-gva-2.exoscale.com":                  false,
	} {
		assert.Equal(t, want, isExoscaleProductionEndpoint(endpoint), endpoint)
	}
}

func TestExoConfigPaths(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("XDG_CONFIG_HOME", filepath.Join(home, "xdg"))

	// Synthetic: the snap package keeps its config in ~/.exoscale.
	snap := exoConfigPaths(func(k string) string {
		if k == "SNAP_USER_COMMON" {
			return "/snap/common"
		}
		return ""
	})
	assert.Equal(t, []string{
		filepath.Join(home, ".exoscale", "exoscale.toml"),
		filepath.Join(home, "exoscale.toml"),
	}, snap)

	// Synthetic: otherwise the OS config directory comes first.
	paths := exoConfigPaths(func(string) string { return "" })
	dir, err := os.UserConfigDir()
	require.NoError(t, err)
	assert.Equal(t, []string{
		filepath.Join(dir, "exoscale", "exoscale.toml"),
		filepath.Join(home, ".exoscale", "exoscale.toml"),
		filepath.Join(home, "exoscale.toml"),
	}, paths)
}
