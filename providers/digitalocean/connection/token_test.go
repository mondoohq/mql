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

// Measured: top-level access-token, context: default and per-command
// defaults (one kept, to show they are ignored) are the layout doctl 2.19.0
// wrote on macOS after `doctl auth init`, 2026-12-20. Synthetic: the
// auth-contexts entry, the shape `doctl auth init --context staging` writes;
// the measured host had no named context. Token values are made up.
const doctlConfigYAML = `access-token: dop_v1_default
account:
  get:
    format: ""
    no-header: false
auth-contexts:
  staging: dop_v1_staging
context: default
`

func writeConfig(t *testing.T, dir string, content string) string {
	t.Helper()
	path := filepath.Join(dir, "doctl", "config.yaml")
	require.NoError(t, os.MkdirAll(filepath.Dir(path), 0o700))
	require.NoError(t, os.WriteFile(path, []byte(content), 0o600))
	return path
}

func sources(env map[string]string, paths ...string) tokenSources {
	return tokenSources{
		getenv:          func(k string) string { return env[k] },
		doctlConfigPath: func() []string { return paths },
	}
}

func TestResolveTokenPrecedence(t *testing.T) {
	cfg := writeConfig(t, t.TempDir(), doctlConfigYAML)
	all := map[string]string{
		EnvToken:       "env_token",
		EnvAccessToken: "env_access_token",
	}

	tok, err := sources(all, cfg).resolve("flag_token", "")
	require.NoError(t, err)
	assert.Equal(t, "flag_token", tok)

	tok, err = sources(all, cfg).resolve("", "")
	require.NoError(t, err)
	assert.Equal(t, "env_token", tok)

	tok, err = sources(map[string]string{EnvAccessToken: "env_access_token"}, cfg).resolve("", "")
	require.NoError(t, err)
	assert.Equal(t, "env_access_token", tok)

	tok, err = sources(nil, cfg).resolve("", "")
	require.NoError(t, err)
	assert.Equal(t, "dop_v1_default", tok)

	// A token given outright wins over a context that doesn't exist.
	tok, err = sources(nil, cfg).resolve("flag_token", "missing")
	require.NoError(t, err)
	assert.Equal(t, "flag_token", tok)
}

func TestResolveTokenDoctlContexts(t *testing.T) {
	cfg := writeConfig(t, t.TempDir(), doctlConfigYAML)

	tok, err := sources(nil, cfg).resolve("", "staging")
	require.NoError(t, err)
	assert.Equal(t, "dop_v1_staging", tok)

	tok, err = sources(nil, cfg).resolve("", "default")
	require.NoError(t, err)
	assert.Equal(t, "dop_v1_default", tok)

	tok, err = sources(map[string]string{EnvContext: "staging"}, cfg).resolve("", "")
	require.NoError(t, err)
	assert.Equal(t, "dop_v1_staging", tok)

	// The flag's context wins over DIGITALOCEAN_CONTEXT.
	tok, err = sources(map[string]string{EnvContext: "staging"}, cfg).resolve("", "default")
	require.NoError(t, err)
	assert.Equal(t, "dop_v1_default", tok)

	_, err = sources(nil, cfg).resolve("", "missing")
	assert.ErrorContains(t, err, `doctl auth context "missing" has no token`)
}

// Synthetic: `doctl auth switch --context staging` sets the current context.
func TestResolveTokenDoctlCurrentContext(t *testing.T) {
	cfg := writeConfig(t, t.TempDir(), `access-token: dop_v1_default
auth-contexts:
  staging: dop_v1_staging
context: staging
`)
	tok, err := sources(nil, cfg).resolve("", "")
	require.NoError(t, err)
	assert.Equal(t, "dop_v1_staging", tok)
}

// Synthetic: no doctl login, an empty login, a malformed file, and the
// legacy ~/.config location; no target showed these.
func TestResolveTokenDoctlConfigEdgeCases(t *testing.T) {
	missing := filepath.Join(t.TempDir(), "doctl", "config.yaml")

	tok, err := sources(nil, missing).resolve("", "")
	require.NoError(t, err)
	assert.Empty(t, tok)

	_, err = sources(nil, missing).resolve("", "staging")
	assert.ErrorContains(t, err, "no doctl config was found")

	empty := writeConfig(t, t.TempDir(), "context: default\n")
	tok, err = sources(nil, empty).resolve("", "")
	require.NoError(t, err)
	assert.Empty(t, tok)

	_, err = sources(nil, empty).resolve("", "default")
	assert.ErrorContains(t, err, `doctl auth context "default" has no token`)

	bad := writeConfig(t, t.TempDir(), "access-token: [unterminated\n")
	_, err = sources(nil, bad).resolve("", "")
	assert.ErrorContains(t, err, "cannot parse doctl config")

	legacy := writeConfig(t, t.TempDir(), "access-token: dop_v1_legacy\n")
	tok, err = sources(nil, missing, legacy).resolve("", "")
	require.NoError(t, err)
	assert.Equal(t, "dop_v1_legacy", tok)
}

func TestDoctlConfigPaths(t *testing.T) {
	cfgDir, err := os.UserConfigDir()
	require.NoError(t, err)
	paths := doctlConfigPaths()
	require.NotEmpty(t, paths)
	assert.Equal(t, filepath.Join(cfgDir, "doctl", "config.yaml"), paths[0])
	assert.Len(t, paths, len(uniq(paths)))
}

func uniq(s []string) map[string]struct{} {
	m := map[string]struct{}{}
	for _, v := range s {
		m[v] = struct{}{}
	}
	return m
}
