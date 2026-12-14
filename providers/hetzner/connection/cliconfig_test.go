// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package connection

import (
	"path/filepath"
	"runtime"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestParseCLIConfig(t *testing.T) {
	// Synthetic: the full cli.toml shape the hcloud CLI writes, including
	// global and per-context [preferences] tables mql doesn't read; layout
	// from the hcloud CLI's config schema (internal/state/config).
	data := []byte(`active_context = "staging"

[preferences]
  debug = false

[[contexts]]
  name = "prod"
  token = "prod-token"

[[contexts]]
  name = "staging"
  token = "staging-token"
  [contexts.preferences]
    endpoint = "https://api.example/v1"
`)
	cfg, err := parseCLIConfig(data)
	require.NoError(t, err)
	assert.Equal(t, "staging", cfg.ActiveContext)
	require.Len(t, cfg.Contexts, 2)
	assert.Equal(t, cliContext{Name: "prod", Token: "prod-token"}, cfg.Contexts[0])
	assert.Equal(t, cliContext{Name: "staging", Token: "staging-token"}, cfg.Contexts[1])

	_, err = parseCLIConfig([]byte("[[contexts]\nname = "))
	assert.Error(t, err)
}

func TestCLIConfigContextToken(t *testing.T) {
	cfg := &cliConfig{
		ActiveContext: "prod",
		Contexts: []cliContext{
			{Name: "prod", Token: "prod-token"},
			{Name: "empty", Token: ""},
		},
	}

	got, err := cfg.contextToken("")
	require.NoError(t, err)
	assert.Equal(t, "prod-token", got)

	got, err = cfg.contextToken("prod")
	require.NoError(t, err)
	assert.Equal(t, "prod-token", got)

	_, err = cfg.contextToken("empty")
	assert.ErrorContains(t, err, `"empty" has no token`)

	_, err = cfg.contextToken("missing")
	assert.ErrorContains(t, err, `"missing" not found`)

	got, err = (&cliConfig{}).contextToken("")
	require.NoError(t, err)
	assert.Empty(t, got)

	// active_context naming a context that was removed from the file
	_, err = (&cliConfig{ActiveContext: "gone"}).contextToken("")
	assert.ErrorContains(t, err, `"gone" not found`)
}

// Synthetic: contexts with made-up tokens.
func TestCLIConfigContextNameForToken(t *testing.T) {
	cfg := &cliConfig{
		Contexts: []cliContext{
			{Name: "prod", Token: "prod-token"},
			{Name: "empty", Token: ""},
			{Name: "prod-copy", Token: "prod-token"},
		},
	}
	assert.Equal(t, "prod", cfg.contextNameForToken("prod-token"))
	assert.Empty(t, cfg.contextNameForToken("unknown-token"))
	// An empty token must not match a context whose token is empty.
	assert.Empty(t, cfg.contextNameForToken(""))
}

func TestCLIConfigPath(t *testing.T) {
	t.Run("HCLOUD_CONFIG overrides the default", func(t *testing.T) {
		t.Setenv(HCLOUD_CONFIG_VAR, "/somewhere/cli.toml")
		assert.Equal(t, "/somewhere/cli.toml", cliConfigPath())
	})

	t.Run("default path", func(t *testing.T) {
		t.Setenv(HCLOUD_CONFIG_VAR, "")
		if runtime.GOOS == "windows" {
			t.Setenv("APPDATA", `C:\Users\u\AppData\Roaming`)
			assert.Equal(t, filepath.Join(`C:\Users\u\AppData\Roaming`, "hcloud", "cli.toml"), cliConfigPath())
			return
		}
		// The hcloud CLI uses ~/.config on macOS too, not ~/Library.
		t.Setenv("HOME", "/home/u")
		assert.Equal(t, "/home/u/.config/hcloud/cli.toml", cliConfigPath())
	})
}
