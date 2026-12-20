// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package connection

import (
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Synthetic: the layout linode-cli's configparser writes after
// `linode-cli configure` for two users (linodecli/configuration/config.py),
// read from the linode-cli source; no linode-cli login was available to
// measure. Keys other than token and default-user are kept to show they are
// ignored. Token values are made up.
const cliConfigINI = `[DEFAULT]
default-user = alice

[alice]
token = alice-token
region = us-east
type = g6-nanode-1

[bob]
token = bob-token

[custom_aliases]
ls = linodes list
`

func writeCLIConfig(t *testing.T, content string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "linode-cli")
	require.NoError(t, os.WriteFile(path, []byte(content), 0o600))
	return path
}

// sources reads the linode-cli config at path (via LINODE_CLI_CONFIG) with
// the given environment.
func sources(env map[string]string, path string) tokenSources {
	return tokenSources{
		getenv: func(k string) string {
			if k == LINODE_CLI_CONFIG_VAR {
				return path
			}
			return env[k]
		},
		homeDir: func() (string, error) { return "/nonexistent-home", nil },
	}
}

func TestResolveTokenPrecedence(t *testing.T) {
	cfg := writeCLIConfig(t, cliConfigINI)
	all := map[string]string{
		LINODE_TOKEN_VAR:     "env-token",
		LINODE_CLI_TOKEN_VAR: "env-cli-token",
	}

	tok, err := sources(all, cfg).resolve("flag-token", "")
	require.NoError(t, err)
	assert.Equal(t, "flag-token", tok.Value)

	tok, err = sources(all, cfg).resolve("", "")
	require.NoError(t, err)
	assert.Equal(t, "env-token", tok.Value)

	tok, err = sources(map[string]string{LINODE_CLI_TOKEN_VAR: "env-cli-token"}, cfg).resolve("", "")
	require.NoError(t, err)
	assert.Equal(t, "env-cli-token", tok.Value)

	tok, err = sources(nil, cfg).resolve("", "")
	require.NoError(t, err)
	assert.Equal(t, "alice-token", tok.Value)

	// A token given outright wins over a user that doesn't exist.
	tok, err = sources(nil, cfg).resolve("flag-token", "missing")
	require.NoError(t, err)
	assert.Equal(t, "flag-token", tok.Value)
}

func TestResolveTokenCLIUsers(t *testing.T) {
	cfg := writeCLIConfig(t, cliConfigINI)

	tok, err := sources(nil, cfg).resolve("", "bob")
	require.NoError(t, err)
	assert.Equal(t, "bob-token", tok.Value)

	tok, err = sources(nil, cfg).resolve("", "alice")
	require.NoError(t, err)
	assert.Equal(t, "alice-token", tok.Value)

	_, err = sources(nil, cfg).resolve("", "missing")
	assert.ErrorContains(t, err, `linode-cli user "missing" is not configured`)

	_, err = sources(nil, cfg).resolve("", "custom_aliases")
	assert.ErrorContains(t, err, `linode-cli user "custom_aliases" has no token`)
}

// Synthetic: config shapes linode-cli reads but the default `configure` flow
// does not write; no target showed these.
func TestResolveTokenCLIConfigShapes(t *testing.T) {
	// A config from before linode-cli supported several users.
	legacy := writeCLIConfig(t, "[DEFAULT]\ntoken = legacy-token\n")
	tok, err := sources(nil, legacy).resolve("", "")
	require.NoError(t, err)
	assert.Equal(t, "legacy-token", tok.Value)

	// A lone user with no default-user is the default, as in linode-cli.
	lone := writeCLIConfig(t, "[carol]\ntoken = carol-token\n")
	tok, err = sources(nil, lone).resolve("", "")
	require.NoError(t, err)
	assert.Equal(t, "carol-token", tok.Value)

	// Several users and no default-user: linode-cli asks; we can't.
	several := writeCLIConfig(t, "[a]\ntoken = a\n\n[b]\ntoken = b\n")
	_, err = sources(nil, several).resolve("", "")
	assert.ErrorContains(t, err, "several users and no default user")

	// default-user names a user with no section.
	dangling := writeCLIConfig(t, "[DEFAULT]\ndefault-user = gone\n")
	_, err = sources(nil, dangling).resolve("", "")
	assert.ErrorContains(t, err, `linode-cli user "gone" is not configured`)

	// A user section without a token inherits the [DEFAULT] token, as
	// configparser does.
	inherit := writeCLIConfig(t, "[DEFAULT]\ndefault-user = dave\ntoken = shared-token\n\n[dave]\nregion = us-east\n")
	tok, err = sources(nil, inherit).resolve("", "")
	require.NoError(t, err)
	assert.Equal(t, "shared-token", tok.Value)

	// configparser lower-cases keys, so a hand-edited Token still counts.
	upper := writeCLIConfig(t, "[DEFAULT]\nDefault-User = erin\n\n[erin]\nToken = erin-token\n")
	tok, err = sources(nil, upper).resolve("", "")
	require.NoError(t, err)
	assert.Equal(t, "erin-token", tok.Value)

	// No user configured at all.
	empty := writeCLIConfig(t, "[DEFAULT]\n")
	tok, err = sources(nil, empty).resolve("", "")
	require.NoError(t, err)
	assert.Empty(t, tok.Value)

	bad := writeCLIConfig(t, "[unterminated\ntoken = x\n")
	_, err = sources(nil, bad).resolve("", "")
	assert.ErrorContains(t, err, "cannot parse linode-cli config")
}

// Synthetic: no linode-cli login at all.
func TestResolveTokenNoCLIConfig(t *testing.T) {
	missing := filepath.Join(t.TempDir(), "linode-cli")

	tok, err := sources(nil, missing).resolve("", "")
	require.NoError(t, err)
	assert.Empty(t, tok.Value)

	_, err = sources(nil, missing).resolve("", "bob")
	assert.ErrorContains(t, err, "there is no linode-cli config")

	noHome := tokenSources{
		getenv:  func(string) string { return "" },
		homeDir: func() (string, error) { return "", errors.New("no home") },
	}
	tok, err = noHome.resolve("", "")
	require.NoError(t, err)
	assert.Empty(t, tok.Value)
}

// Synthetic: the path rules of linodecli/configuration/helpers.py.
func TestCLIConfigPath(t *testing.T) {
	home := t.TempDir()
	src := func(env map[string]string) tokenSources {
		return tokenSources{
			getenv:  func(k string) string { return env[k] },
			homeDir: func() (string, error) { return home, nil },
		}
	}

	p, err := src(nil).cliConfigPath()
	require.NoError(t, err)
	assert.Equal(t, filepath.Join(home, ".config", "linode-cli"), p)

	p, err = src(map[string]string{"XDG_CONFIG_HOME": "/xdg"}).cliConfigPath()
	require.NoError(t, err)
	assert.Equal(t, filepath.Join("/xdg", "linode-cli"), p)

	p, err = src(map[string]string{LINODE_CLI_CONFIG_VAR: "~/custom/cli.ini"}).cliConfigPath()
	require.NoError(t, err)
	assert.Equal(t, filepath.Join(home, "custom", "cli.ini"), p)

	// The legacy ~/.linode-cli wins over the XDG path once it exists.
	require.NoError(t, os.WriteFile(filepath.Join(home, ".linode-cli"), []byte("[DEFAULT]\n"), 0o600))
	p, err = src(map[string]string{"XDG_CONFIG_HOME": "/xdg"}).cliConfigPath()
	require.NoError(t, err)
	assert.Equal(t, filepath.Join(home, ".linode-cli"), p)

	// LINODE_CLI_CONFIG wins over the legacy file.
	p, err = src(map[string]string{LINODE_CLI_CONFIG_VAR: "/etc/linode-cli"}).cliConfigPath()
	require.NoError(t, err)
	assert.Equal(t, "/etc/linode-cli", p)
}

// Synthetic: api_host and api_scheme as linode-cli's `configure` writes them
// for an API override; no target showed this.
func TestResolveTokenCLIAPIURL(t *testing.T) {
	cfg := writeCLIConfig(t, cliConfigINI)
	tok, err := sources(nil, cfg).resolve("", "")
	require.NoError(t, err)
	assert.True(t, tok.FromCLI)
	assert.Equal(t, "https://api.linode.com", tok.APIURL)

	custom := writeCLIConfig(t, "[DEFAULT]\ndefault-user = dev\n\n[dev]\ntoken = dev-token\napi_host = api.dev.example\napi_scheme = http\n")
	tok, err = sources(nil, custom).resolve("", "")
	require.NoError(t, err)
	assert.Equal(t, "http://api.dev.example", tok.APIURL)

	env, err := sources(map[string]string{LINODE_TOKEN_VAR: "env-token"}, cfg).resolve("", "")
	require.NoError(t, err)
	assert.False(t, env.FromCLI)
}

// Synthetic: which API URLs a token from linode-cli's config may go to.
func TestTokenCheckAPIURL(t *testing.T) {
	cli := Token{Value: "t", FromCLI: true, APIURL: "https://api.linode.com"}
	assert.NoError(t, cli.CheckAPIURL(""))
	assert.NoError(t, cli.CheckAPIURL("https://api.linode.com"))
	assert.NoError(t, cli.CheckAPIURL("https://API.linode.com/"))
	assert.ErrorContains(t, cli.CheckAPIURL("https://attacker.example"), "is not sent to")
	assert.Error(t, cli.CheckAPIURL("http://api.linode.com"))
	assert.Error(t, cli.CheckAPIURL("https://api.linode.com.attacker.example"))
	assert.Error(t, cli.CheckAPIURL("https://api.linode.com/proxy"))
	assert.Error(t, cli.CheckAPIURL("https://user@api.linode.com"))

	// A token the caller supplied goes wherever the caller says.
	assert.NoError(t, Token{Value: "t"}.CheckAPIURL("https://other.example"))
}
