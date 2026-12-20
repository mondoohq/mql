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

var testNow = time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)

// Synthetic: the shape wrangler writes to config/default.toml after
// `wrangler login` (UserAuthConfig in workers-sdk packages/workers-auth).
const wranglerLogin = `oauth_token = "oauth-abc"
expiration_time = "2026-12-20T12:45:00.000Z"
refresh_token = "refresh-xyz"
scopes = [ "account:read", "user:read", "zone:read", "offline_access" ]
`

type testSources struct {
	env      map[string]string
	dir      string
	cwd      string
	warnings []string
}

func newTestSources(t *testing.T) *testSources {
	return &testSources{env: map[string]string{}, dir: t.TempDir(), cwd: "/work/site"}
}

func (ts *testSources) sources() tokenSources {
	return tokenSources{
		getenv:            func(k string) string { return ts.env[k] },
		wranglerConfigDir: func() string { return ts.dir },
		getwd:             func() (string, error) { return ts.cwd, nil },
		now:               func() time.Time { return testNow },
		warnDeprecated:    func(old, repl string) { ts.warnings = append(ts.warnings, old+"->"+repl) },
	}
}

func (ts *testSources) write(t *testing.T, rel, content string) {
	t.Helper()
	p := filepath.Join(ts.dir, rel)
	require.NoError(t, os.MkdirAll(filepath.Dir(p), 0o700))
	require.NoError(t, os.WriteFile(p, []byte(content), 0o600))
}

func TestResolveTokenPrecedence(t *testing.T) {
	ts := newTestSources(t)
	ts.write(t, "config/default.toml", wranglerLogin)
	ts.env[EnvAPIToken] = "vendor"
	ts.env[EnvLegacyAPIToken] = "legacy"
	ts.env[EnvDeprecatedToken] = "deprecated"

	tok, src, err := ts.sources().resolve("flag")
	require.NoError(t, err)
	assert.Equal(t, "flag", tok)
	assert.Equal(t, SourceFlag, src)

	tok, src, err = ts.sources().resolve("")
	require.NoError(t, err)
	assert.Equal(t, "vendor", tok)
	assert.Equal(t, SourceEnv, src)

	delete(ts.env, EnvAPIToken)
	tok, _, err = ts.sources().resolve("")
	require.NoError(t, err)
	assert.Equal(t, "legacy", tok)

	delete(ts.env, EnvLegacyAPIToken)
	assert.Empty(t, ts.warnings, "no warning while a vendor variable supplies the token")
	tok, src, err = ts.sources().resolve("")
	require.NoError(t, err)
	assert.Equal(t, "deprecated", tok)
	assert.Equal(t, SourceEnv, src)
	assert.Equal(t, []string{"CLOUDFLARE_TOKEN->CLOUDFLARE_API_TOKEN"}, ts.warnings)

	delete(ts.env, EnvDeprecatedToken)
	tok, src, err = ts.sources().resolve("")
	require.NoError(t, err)
	assert.Equal(t, "oauth-abc", tok)
	assert.Equal(t, SourceWranglerOAuth, src)
}

func TestResolveTokenNothingConfigured(t *testing.T) {
	ts := newTestSources(t)
	tok, src, err := ts.sources().resolve("")
	require.NoError(t, err)
	assert.Empty(t, tok)
	assert.Equal(t, SourceNone, src)
}

func TestWranglerTokenExpired(t *testing.T) {
	// Synthetic: a login whose expiry has passed, and one without an expiry,
	// which wrangler also treats as expired.
	for _, cfg := range []string{
		"oauth_token = \"old\"\nexpiration_time = \"2026-12-20T11:59:59.000Z\"\n",
		"oauth_token = \"old\"\n",
	} {
		ts := newTestSources(t)
		ts.write(t, "config/default.toml", cfg)
		_, _, err := ts.sources().resolve("")
		require.Error(t, err)
		assert.Contains(t, err.Error(), "wrangler whoami")
	}
}

func TestWranglerLegacyAPIToken(t *testing.T) {
	// Synthetic: wrangler v1 `wrangler config` wrote api_token.
	ts := newTestSources(t)
	ts.write(t, "config/default.toml", "api_token = \"v1-token\"\n")
	tok, src, err := ts.sources().resolve("")
	require.NoError(t, err)
	assert.Equal(t, "v1-token", tok)
	assert.Equal(t, SourceWranglerToken, src)
}

func TestWranglerProfiles(t *testing.T) {
	ts := newTestSources(t)
	ts.write(t, "config/default.toml", wranglerLogin)
	ts.write(t, "config/work.toml", "oauth_token = \"work-token\"\nexpiration_time = \"2026-12-20T13:00:00Z\"\n")

	ts.env[EnvAuthProfile] = "work"
	tok, _, err := ts.sources().resolve("")
	require.NoError(t, err)
	assert.Equal(t, "work-token", tok)

	ts.env[EnvAuthProfile] = "missing"
	_, _, err = ts.sources().resolve("")
	require.Error(t, err, "a named profile without a login must not fall back to the default account")

	ts.env[EnvAuthProfile] = "../default"
	_, _, err = ts.sources().resolve("")
	require.Error(t, err)

	delete(ts.env, EnvAuthProfile)
	ts.write(t, "profiles/directory-bindings.json", `{"/work":"work","/work/other":"missing"}`)
	tok, _, err = ts.sources().resolve("")
	require.NoError(t, err)
	assert.Equal(t, "work-token", tok, "the profile bound to a parent directory applies")

	ts.cwd = "/work/other/sub"
	_, _, err = ts.sources().resolve("")
	require.Error(t, err, "the longest bound directory wins, and its missing login is an error")

	ts.cwd = "/workspace"
	tok, _, err = ts.sources().resolve("")
	require.NoError(t, err)
	assert.Equal(t, "oauth-abc", tok, "/workspace is not inside /work")
}

func TestWranglerKeyring(t *testing.T) {
	// Synthetic: `wrangler login --use-keyring` leaves only the encrypted file.
	ts := newTestSources(t)
	ts.write(t, "config/default.enc", "{}")
	_, _, err := ts.sources().resolve("")
	require.Error(t, err)
	assert.Contains(t, err.Error(), "keyring")
}

func TestXdgConfigDir(t *testing.T) {
	noEnv := func(string) string { return "" }
	assert.Equal(t, filepath.Join("/h", "Library", "Preferences"), xdgConfigDir("darwin", noEnv, "/h"))
	assert.Equal(t, filepath.Join("/h", ".config"), xdgConfigDir("linux", noEnv, "/h"))
	assert.Equal(t, filepath.Join("/h", "AppData", "Roaming", "xdg.config"), xdgConfigDir("windows", noEnv, "/h"))
	xdg := func(k string) string {
		if k == "XDG_CONFIG_HOME" {
			return "/xdg"
		}
		return ""
	}
	assert.Equal(t, "/xdg", xdgConfigDir("darwin", xdg, "/h"))
}
