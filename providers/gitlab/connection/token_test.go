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

func testSources(t *testing.T, env map[string]string, configYAML string) tokenSources {
	t.Helper()
	path := filepath.Join(t.TempDir(), "config.yml")
	if configYAML != "" {
		require.NoError(t, os.WriteFile(path, []byte(configYAML), 0o600))
	}
	return tokenSources{
		getenv:          func(k string) string { return env[k] },
		glabConfigPaths: func() []string { return []string{path} },
		now:             func() time.Time { return testNow },
	}
}

// Synthetic: a personal access token login, the shape `glab auth login`
// writes with --token when no keyring is in use.
const patConfig = `
hosts:
    gitlab.com:
        token: glpat-file
        api_protocol: https
        api_host: gitlab.com
    gitlab.example.com:
        token: glpat-selfmanaged
`

func TestResolveTokenPrecedence(t *testing.T) {
	t.Run("flag wins over env and glab", func(t *testing.T) {
		s := testSources(t, map[string]string{"GITLAB_TOKEN": "env"}, patConfig)
		tok, err := s.resolve("flag", "")
		require.NoError(t, err)
		assert.Equal(t, Token{Value: "flag"}, tok)
	})

	t.Run("GITLAB_TOKEN wins over GITLAB_ACCESS_TOKEN", func(t *testing.T) {
		s := testSources(t, map[string]string{"GITLAB_TOKEN": "a", "GITLAB_ACCESS_TOKEN": "b"}, patConfig)
		tok, err := s.resolve("", "")
		require.NoError(t, err)
		assert.Equal(t, "a", tok.Value)
	})

	t.Run("GITLAB_ACCESS_TOKEN wins over glab", func(t *testing.T) {
		s := testSources(t, map[string]string{"GITLAB_ACCESS_TOKEN": "b"}, patConfig)
		tok, err := s.resolve("", "")
		require.NoError(t, err)
		assert.Equal(t, Token{Value: "b"}, tok)
	})

	t.Run("OAUTH_TOKEN is not read", func(t *testing.T) {
		s := testSources(t, map[string]string{"OAUTH_TOKEN": "c"}, "")
		tok, err := s.resolve("", "")
		require.NoError(t, err)
		assert.Empty(t, tok.Value)
	})

	t.Run("GLAB_IS_OAUTH2 marks an env token as OAuth", func(t *testing.T) {
		s := testSources(t, map[string]string{"GITLAB_TOKEN": "a", "GLAB_IS_OAUTH2": "true"}, "")
		tok, err := s.resolve("", "")
		require.NoError(t, err)
		assert.Equal(t, Token{Value: "a", OAuth: true}, tok)
	})

	t.Run("glab token for gitlab.com when no URL is set", func(t *testing.T) {
		s := testSources(t, nil, patConfig)
		tok, err := s.resolve("", "")
		require.NoError(t, err)
		assert.Equal(t, Token{Value: "glpat-file"}, tok)
	})

	t.Run("glab token for the host of the URL", func(t *testing.T) {
		s := testSources(t, nil, patConfig)
		tok, err := s.resolve("", "https://GitLab.Example.com:443/")
		require.NoError(t, err)
		assert.Equal(t, "glpat-selfmanaged", tok.Value)
	})

	t.Run("a token saved for another host is never used", func(t *testing.T) {
		s := testSources(t, nil, patConfig)
		tok, err := s.resolve("", "https://gitlab.other.example")
		require.NoError(t, err)
		assert.Empty(t, tok.Value)
	})

	t.Run("a different port is a different host", func(t *testing.T) {
		s := testSources(t, nil, patConfig)
		tok, err := s.resolve("", "https://gitlab.example.com:8443")
		require.NoError(t, err)
		assert.Empty(t, tok.Value)
	})

	t.Run("glab token never goes over http when glab uses https", func(t *testing.T) {
		s := testSources(t, nil, patConfig)
		_, err := s.resolve("", "http://gitlab.example.com")
		require.Error(t, err)
		assert.Contains(t, err.Error(), "https://gitlab.example.com")
	})

	t.Run("glab token over http when glab's api_protocol is http", func(t *testing.T) {
		// Synthetic: a lab instance glab was told to reach over http.
		s := testSources(t, nil, "hosts:\n  gitlab.lab:\n    token: glpat-lab\n    api_protocol: http\n")
		tok, err := s.resolve("", "http://gitlab.lab")
		require.NoError(t, err)
		assert.Equal(t, "glpat-lab", tok.Value)

		_, err = s.resolve("", "https://gitlab.lab")
		require.Error(t, err)
	})

	t.Run("glab token goes only to the entry's api_host", func(t *testing.T) {
		// Synthetic: an instance whose API lives on its own host name.
		s := testSources(t, nil, "hosts:\n  gitlab.corp.example:\n    token: glpat-corp\n    api_host: api.corp.example\n")
		_, err := s.resolve("", "https://gitlab.corp.example")
		require.Error(t, err)
		assert.Contains(t, err.Error(), "https://api.corp.example")

		tok, err := s.resolve("", "https://api.corp.example")
		require.NoError(t, err)
		assert.Equal(t, "glpat-corp", tok.Value)
	})

	t.Run("two hosts with the same API host are ambiguous", func(t *testing.T) {
		// Synthetic: two host names in front of one API host.
		s := testSources(t, nil, "hosts:\n  a.example:\n    token: t1\n    api_host: api.example\n  b.example:\n    token: t2\n    api_host: api.example\n")
		_, err := s.resolve("", "https://api.example")
		require.Error(t, err)
		assert.Contains(t, err.Error(), "a.example, b.example")
	})

	t.Run("no glab config", func(t *testing.T) {
		s := testSources(t, nil, "")
		tok, err := s.resolve("", "")
		require.NoError(t, err)
		assert.Empty(t, tok.Value)
	})

	t.Run("unparseable URL", func(t *testing.T) {
		s := testSources(t, nil, patConfig)
		_, err := s.resolve("", "https://")
		require.Error(t, err)
	})
}

func TestGlabHostToken(t *testing.T) {
	t.Run("host without a token falls through", func(t *testing.T) {
		// Synthetic: a host entry glab created with `glab config set --host`.
		s := testSources(t, nil, "hosts:\n  gitlab.com:\n    api_protocol: https\n")
		tok, err := s.resolve("", "")
		require.NoError(t, err)
		assert.Empty(t, tok.Value)
	})

	t.Run("token in the keyring is an error", func(t *testing.T) {
		// Measured: glab v1.116.0 on macOS, OAuth login with the keyring
		// (2026-12-20). The host entry has use_keyring and is_oauth2 set and
		// no token key at all; the tokens live in the macOS keychain.
		s := testSources(t, nil, `
hosts:
    gitlab.com:
        api_protocol: https
        api_host: gitlab.com
        use_keyring: "true"
        is_oauth2: "true"
        oauth2_expiry_date: "2026-12-11T19:59:13-08:00"
        git_protocol: https
`)
		_, err := s.resolve("", "")
		require.Error(t, err)
		assert.Contains(t, err.Error(), "keyring")
		assert.Contains(t, err.Error(), "GITLAB_TOKEN")
	})

	t.Run("unexpired OAuth token", func(t *testing.T) {
		// Synthetic: OAuth login stored in the file, expiry in RFC 3339 as
		// glab writes it.
		s := testSources(t, nil, `
hosts:
    gitlab.com:
        token: oauth-access
        oauth2_refresh_token: refresh
        oauth2_expiry_date: "2026-12-20T14:00:00Z"
        is_oauth2: "true"
`)
		tok, err := s.resolve("", "")
		require.NoError(t, err)
		assert.Equal(t, Token{Value: "oauth-access", OAuth: true}, tok)
	})

	t.Run("unquoted is_oauth2 and RFC 822 expiry", func(t *testing.T) {
		// Synthetic: a hand-edited file with an unquoted boolean, and the
		// RFC 822 expiry older glab releases wrote.
		s := testSources(t, nil, `
hosts:
    gitlab.com:
        token: oauth-access
        oauth2_expiry_date: "21 Dec 26 12:00 UTC"
        is_oauth2: true
`)
		tok, err := s.resolve("", "")
		require.NoError(t, err)
		assert.True(t, tok.OAuth)
	})

	t.Run("expired OAuth token tells the user how to refresh", func(t *testing.T) {
		s := testSources(t, nil, `
hosts:
    gitlab.com:
        token: oauth-access
        oauth2_expiry_date: "2026-12-20T11:00:00Z"
        is_oauth2: "true"
`)
		_, err := s.resolve("", "")
		require.Error(t, err)
		assert.Contains(t, err.Error(), "glab auth status --hostname gitlab.com")
	})

	t.Run("OAuth token inside glab's refresh window counts as expired", func(t *testing.T) {
		s := testSources(t, nil, `
hosts:
    gitlab.com:
        token: oauth-access
        oauth2_expiry_date: "2026-12-20T12:03:00Z"
        is_oauth2: "true"
`)
		_, err := s.resolve("", "")
		require.Error(t, err)
	})

	t.Run("unreadable expiry is an error", func(t *testing.T) {
		s := testSources(t, nil, `
hosts:
    gitlab.com:
        token: oauth-access
        oauth2_expiry_date: "tomorrow"
        is_oauth2: "true"
`)
		_, err := s.resolve("", "")
		require.Error(t, err)
	})

	t.Run("malformed config is an error", func(t *testing.T) {
		s := testSources(t, nil, "hosts: [")
		_, err := s.resolve("", "")
		require.Error(t, err)
	})
}

func TestGlabConfigPaths(t *testing.T) {
	home, err := os.UserHomeDir()
	require.NoError(t, err)
	legacy := filepath.Join(home, ".config", "glab-cli", "config.yml")

	t.Run("GLAB_CONFIG_DIR is the only path", func(t *testing.T) {
		getenv := func(k string) string {
			return map[string]string{"GLAB_CONFIG_DIR": "/cfg", "XDG_CONFIG_HOME": "/xdg"}[k]
		}
		assert.Equal(t, []string{filepath.Join("/cfg", "config.yml")}, glabConfigPathsFrom(getenv))
	})

	t.Run("legacy first, then XDG_CONFIG_HOME", func(t *testing.T) {
		getenv := func(k string) string {
			return map[string]string{"XDG_CONFIG_HOME": "/xdg"}[k]
		}
		paths := glabConfigPathsFrom(getenv)
		require.GreaterOrEqual(t, len(paths), 2)
		assert.Equal(t, legacy, paths[0])
		assert.Equal(t, filepath.Join("/xdg", "glab-cli", "config.yml"), paths[1])
	})

	t.Run("the first file that exists wins", func(t *testing.T) {
		dir := t.TempDir()
		first := filepath.Join(dir, "a.yml")
		second := filepath.Join(dir, "b.yml")
		require.NoError(t, os.WriteFile(first, []byte("hosts: {}\n"), 0o600))
		require.NoError(t, os.WriteFile(second, []byte(patConfig), 0o600))
		s := tokenSources{
			getenv:          func(string) string { return "" },
			glabConfigPaths: func() []string { return []string{filepath.Join(dir, "missing.yml"), first, second} },
			now:             func() time.Time { return testNow },
		}
		tok, err := s.resolve("", "")
		require.NoError(t, err)
		assert.Empty(t, tok.Value)
	})
}

func TestResolveTokenNeverReadsGlab(t *testing.T) {
	// ResolveToken serves inventories, whose URL this machine's user did not
	// pick, so glab's login must stay out of it.
	dir := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(dir, "config.yml"), []byte(patConfig), 0o600))
	t.Setenv("GLAB_CONFIG_DIR", dir)
	t.Setenv("GITLAB_TOKEN", "")
	t.Setenv("GITLAB_ACCESS_TOKEN", "")
	assert.Empty(t, ResolveToken("").Value)

	tok, err := ResolveCLIToken("", "")
	require.NoError(t, err)
	assert.Equal(t, "glpat-file", tok.Value)
}

func TestResolveURL(t *testing.T) {
	env := func(m map[string]string) tokenSources {
		return tokenSources{getenv: func(k string) string { return m[k] }}
	}
	assert.Equal(t, "https://flag.example", env(map[string]string{"GITLAB_HOST": "env.example"}).resolveURL("https://flag.example"))
	assert.Equal(t, "https://env.example", env(map[string]string{"GITLAB_HOST": "env.example"}).resolveURL(""))
	assert.Equal(t, "http://env.example", env(map[string]string{"GITLAB_URI": "http://env.example"}).resolveURL(""))
	assert.Equal(t, "https://gl.example", env(map[string]string{"GL_HOST": "gl.example"}).resolveURL(""))
	assert.Equal(t, "https://a.example", env(map[string]string{"GITLAB_HOST": "a.example", "GL_HOST": "b.example"}).resolveURL(""))
	assert.Equal(t, "", env(nil).resolveURL(""))
}
