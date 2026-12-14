// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package connection

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/providers-sdk/v1/inventory"
	"go.mondoo.com/mql/providers-sdk/v1/vault"
)

// isolateCLIConfig points the hcloud CLI config at path (a file that may not
// exist) and clears the env vars GetToken reads, so a developer's own
// ~/.config/hcloud/cli.toml or shell environment can't leak into a test.
func isolateCLIConfig(t *testing.T, path string) {
	t.Helper()
	t.Setenv(HCLOUD_CONFIG_VAR, path)
	t.Setenv(HCLOUD_CONTEXT_VAR, "")
	t.Setenv(HCLOUD_TOKEN_VAR, "")
}

func writeCLIConfig(t *testing.T, content string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "cli.toml")
	require.NoError(t, os.WriteFile(path, []byte(content), 0o600))
	return path
}

func TestGetToken(t *testing.T) {
	missing := filepath.Join(t.TempDir(), "absent.toml")
	t.Run("returns false when nothing is set", func(t *testing.T) {
		isolateCLIConfig(t, missing)
		t.Setenv(HCLOUD_TOKEN_VAR, "")
		conf := &inventory.Config{Options: map[string]string{}}
		got, ok, err := GetToken(conf)
		require.NoError(t, err)
		assert.False(t, ok)
		assert.Empty(t, got)
	})

	t.Run("falls back to env var", func(t *testing.T) {
		isolateCLIConfig(t, missing)
		t.Setenv(HCLOUD_TOKEN_VAR, "from-env")
		conf := &inventory.Config{Options: map[string]string{}}
		got, ok, err := GetToken(conf)
		require.NoError(t, err)
		assert.True(t, ok)
		assert.Equal(t, "from-env", got)
	})

	t.Run("flag option overrides env var", func(t *testing.T) {
		isolateCLIConfig(t, missing)
		t.Setenv(HCLOUD_TOKEN_VAR, "from-env")
		conf := &inventory.Config{Options: map[string]string{OPTION_TOKEN: "from-flag"}}
		got, ok, err := GetToken(conf)
		require.NoError(t, err)
		assert.True(t, ok)
		assert.Equal(t, "from-flag", got)
	})

	t.Run("password credential overrides env and flag", func(t *testing.T) {
		isolateCLIConfig(t, missing)
		t.Setenv(HCLOUD_TOKEN_VAR, "from-env")
		conf := &inventory.Config{
			Options:     map[string]string{OPTION_TOKEN: "from-flag"},
			Credentials: []*vault.Credential{vault.NewPasswordCredential("", "from-cred")},
		}
		got, ok, err := GetToken(conf)
		require.NoError(t, err)
		assert.True(t, ok)
		assert.Equal(t, "from-cred", got)
	})

	t.Run("empty option value falls through to env", func(t *testing.T) {
		isolateCLIConfig(t, missing)
		t.Setenv(HCLOUD_TOKEN_VAR, "from-env")
		conf := &inventory.Config{Options: map[string]string{OPTION_TOKEN: ""}}
		got, ok, err := GetToken(conf)
		require.NoError(t, err)
		assert.True(t, ok)
		assert.Equal(t, "from-env", got)
	})

	t.Run("unsupported credential type is ignored", func(t *testing.T) {
		isolateCLIConfig(t, missing)
		t.Setenv(HCLOUD_TOKEN_VAR, "from-env")
		conf := &inventory.Config{
			Options: map[string]string{},
			Credentials: []*vault.Credential{
				{Type: vault.CredentialType_private_key, Secret: []byte("nope")},
			},
		}
		got, ok, err := GetToken(conf)
		require.NoError(t, err)
		assert.True(t, ok)
		assert.Equal(t, "from-env", got)
	})

	t.Run("empty credential secret is skipped", func(t *testing.T) {
		isolateCLIConfig(t, missing)
		t.Setenv(HCLOUD_TOKEN_VAR, "from-env")
		conf := &inventory.Config{
			Options: map[string]string{},
			Credentials: []*vault.Credential{
				{Type: vault.CredentialType_password, Secret: nil},
			},
		}
		got, ok, err := GetToken(conf)
		require.NoError(t, err)
		assert.True(t, ok)
		assert.Equal(t, "from-env", got)
	})

	t.Run("later credential wins over earlier", func(t *testing.T) {
		isolateCLIConfig(t, missing)
		t.Setenv(HCLOUD_TOKEN_VAR, "")
		conf := &inventory.Config{
			Options: map[string]string{},
			Credentials: []*vault.Credential{
				vault.NewPasswordCredential("", "first"),
				vault.NewPasswordCredential("", "second"),
			},
		}
		got, ok, err := GetToken(conf)
		require.NoError(t, err)
		require.True(t, ok)
		assert.Equal(t, "second", got)
	})
}

// Synthetic: cli.toml layout as written by `hcloud context create`, from the
// hcloud CLI's config schema (internal/state/config); no target showed these
// tokens.
const twoContextConfig = `active_context = "prod"

[[contexts]]
name = "prod"
token = "prod-token"

[[contexts]]
name = "staging"
token = "staging-token"
`

func TestGetTokenFromCLIContext(t *testing.T) {
	t.Run("active context is used when nothing else is set", func(t *testing.T) {
		isolateCLIConfig(t, writeCLIConfig(t, twoContextConfig))
		got, ok, err := GetToken(&inventory.Config{Options: map[string]string{}})
		require.NoError(t, err)
		assert.True(t, ok)
		assert.Equal(t, "prod-token", got)
	})

	t.Run("context flag selects a context", func(t *testing.T) {
		isolateCLIConfig(t, writeCLIConfig(t, twoContextConfig))
		got, ok, err := GetToken(&inventory.Config{Options: map[string]string{OPTION_CONTEXT: "staging"}})
		require.NoError(t, err)
		assert.True(t, ok)
		assert.Equal(t, "staging-token", got)
	})

	t.Run("HCLOUD_CONTEXT selects a context", func(t *testing.T) {
		isolateCLIConfig(t, writeCLIConfig(t, twoContextConfig))
		t.Setenv(HCLOUD_CONTEXT_VAR, "staging")
		got, ok, err := GetToken(&inventory.Config{Options: map[string]string{}})
		require.NoError(t, err)
		assert.True(t, ok)
		assert.Equal(t, "staging-token", got)
	})

	t.Run("context flag beats HCLOUD_TOKEN", func(t *testing.T) {
		isolateCLIConfig(t, writeCLIConfig(t, twoContextConfig))
		t.Setenv(HCLOUD_TOKEN_VAR, "from-env")
		got, _, err := GetToken(&inventory.Config{Options: map[string]string{OPTION_CONTEXT: "staging"}})
		require.NoError(t, err)
		assert.Equal(t, "staging-token", got)
	})

	t.Run("HCLOUD_TOKEN beats HCLOUD_CONTEXT and the active context", func(t *testing.T) {
		isolateCLIConfig(t, writeCLIConfig(t, twoContextConfig))
		t.Setenv(HCLOUD_TOKEN_VAR, "from-env")
		t.Setenv(HCLOUD_CONTEXT_VAR, "staging")
		got, _, err := GetToken(&inventory.Config{Options: map[string]string{}})
		require.NoError(t, err)
		assert.Equal(t, "from-env", got)
	})

	t.Run("token flag beats context flag", func(t *testing.T) {
		isolateCLIConfig(t, writeCLIConfig(t, twoContextConfig))
		got, _, err := GetToken(&inventory.Config{Options: map[string]string{
			OPTION_TOKEN:   "from-flag",
			OPTION_CONTEXT: "staging",
		}})
		require.NoError(t, err)
		assert.Equal(t, "from-flag", got)
	})

	t.Run("credential skips the config file", func(t *testing.T) {
		isolateCLIConfig(t, writeCLIConfig(t, "not = [valid toml"))
		got, _, err := GetToken(&inventory.Config{
			Options:     map[string]string{OPTION_CONTEXT: "prod"},
			Credentials: []*vault.Credential{vault.NewPasswordCredential("", "from-cred")},
		})
		require.NoError(t, err)
		assert.Equal(t, "from-cred", got)
	})

	t.Run("unknown context is an error", func(t *testing.T) {
		isolateCLIConfig(t, writeCLIConfig(t, twoContextConfig))
		_, ok, err := GetToken(&inventory.Config{Options: map[string]string{OPTION_CONTEXT: "dev"}})
		require.Error(t, err)
		assert.False(t, ok)
		assert.Contains(t, err.Error(), `"dev" not found`)
	})

	t.Run("named context with no config file is an error", func(t *testing.T) {
		isolateCLIConfig(t, filepath.Join(t.TempDir(), "absent.toml"))
		_, _, err := GetToken(&inventory.Config{Options: map[string]string{OPTION_CONTEXT: "prod"}})
		require.Error(t, err)
	})

	t.Run("no config file and no context is not an error", func(t *testing.T) {
		isolateCLIConfig(t, filepath.Join(t.TempDir(), "absent.toml"))
		got, ok, err := GetToken(&inventory.Config{Options: map[string]string{}})
		require.NoError(t, err)
		assert.False(t, ok)
		assert.Empty(t, got)
	})

	t.Run("config file without active context yields no token", func(t *testing.T) {
		isolateCLIConfig(t, writeCLIConfig(t, "[[contexts]]\nname = \"prod\"\ntoken = \"prod-token\"\n"))
		got, ok, err := GetToken(&inventory.Config{Options: map[string]string{}})
		require.NoError(t, err)
		assert.False(t, ok)
		assert.Empty(t, got)
	})

	t.Run("malformed config file is an error", func(t *testing.T) {
		isolateCLIConfig(t, writeCLIConfig(t, "active_context = "))
		_, _, err := GetToken(&inventory.Config{Options: map[string]string{}})
		require.Error(t, err)
	})
}

func TestGetEndpoint(t *testing.T) {
	t.Run("returns false when nothing is set", func(t *testing.T) {
		t.Setenv(HCLOUD_ENDPOINT_VAR, "")
		conf := &inventory.Config{Options: map[string]string{}}
		got, ok := GetEndpoint(conf)
		assert.False(t, ok)
		assert.Empty(t, got)
	})

	t.Run("env value", func(t *testing.T) {
		t.Setenv(HCLOUD_ENDPOINT_VAR, "https://api.example/")
		conf := &inventory.Config{Options: map[string]string{}}
		got, ok := GetEndpoint(conf)
		assert.True(t, ok)
		assert.Equal(t, "https://api.example/", got)
	})

	t.Run("flag option overrides env", func(t *testing.T) {
		t.Setenv(HCLOUD_ENDPOINT_VAR, "https://api.example/")
		conf := &inventory.Config{Options: map[string]string{OPTION_ENDPOINT: "https://override/"}}
		got, ok := GetEndpoint(conf)
		assert.True(t, ok)
		assert.Equal(t, "https://override/", got)
	})
}
