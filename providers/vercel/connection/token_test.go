// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package connection

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// now is the clock of every case: 2026-12-20, in Unix seconds.
var testNow = time.Unix(1797796800, 0)

func testSources(home string, goos string, env map[string]string) tokenSources {
	return tokenSources{
		getenv:  func(k string) string { return env[k] },
		goos:    goos,
		homeDir: func() (string, error) { return home, nil },
		now:     func() time.Time { return testNow },
	}
}

func writeFile(t *testing.T, path string, content string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
}

func wantErrContains(t *testing.T, err error, sub string) {
	t.Helper()
	if err == nil {
		t.Fatalf("want an error containing %q, got none", sub)
	}
	if !strings.Contains(err.Error(), sub) {
		t.Errorf("want an error containing %q, got %v", sub, err)
	}
}

// Measured: the keys of auth.json written by `vercel login` with Vercel CLI
// 63.1.2 on macOS, 2026-12-20. The values are replaced.
const measuredAuthJSON = `{
  "// Note": "This is your Vercel credentials file. DO NOT SHARE!",
  "// Docs": "https://vercel.com/docs/projects/project-configuration/global-configuration#auth.json",
  "token": "cli-token",
  "userId": "user-id",
  "refreshToken": "refresh-token",
  "expiresAt": 1797800000,
  "cachedUser": {"id": "user-id", "username": "someone"}
}`

func TestResolveTokenPrecedence(t *testing.T) {
	home := t.TempDir()
	writeFile(t, filepath.Join(home, ".local", "share", "com.vercel.cli", "auth.json"), measuredAuthJSON)

	cases := []struct {
		name  string
		flag  string
		env   map[string]string
		token string
	}{
		// Synthetic: each source wins over the ones after it.
		{"flag wins", " flag-token ", map[string]string{EnvToken: "env", EnvAPIToken: "api"}, "flag-token"},
		{"VERCEL_TOKEN before VERCEL_API_TOKEN", "", map[string]string{EnvToken: "env", EnvAPIToken: "api"}, "env"},
		{"VERCEL_API_TOKEN before the CLI login", "", map[string]string{EnvAPIToken: "api"}, "api"},
		{"blank variables fall through to the CLI login", "", map[string]string{EnvToken: "  "}, "cli-token"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := testSources(home, "linux", tc.env).resolve(tc.flag)
			noError(t, err)
			equal(t, tc.token, got)
		})
	}
}

func TestCLIGlobalDirs(t *testing.T) {
	cases := []struct {
		name string
		goos string
		env  map[string]string
		want []string
	}{
		// Synthetic: the directories of xdg-app-paths 5.1.0, which the Vercel CLI uses.
		{"linux", "linux", nil, []string{
			"/h/.local/share/com.vercel.cli", "/h/.now", "/h/.local/share/now",
		}},
		{"macOS", "darwin", nil, []string{
			"/h/Library/Application Support/com.vercel.cli", "/h/.now", "/h/Library/Application Support/now",
		}},
		{"XDG_DATA_HOME on macOS", "darwin", map[string]string{"XDG_DATA_HOME": "/x"}, []string{
			"/x/com.vercel.cli", "/h/.now", "/x/now",
		}},
		{"XDG_DATA_DIRS", "linux", map[string]string{"XDG_DATA_DIRS": "/a" + string(filepath.ListSeparator) + "/b"}, []string{
			"/h/.local/share/com.vercel.cli", "/a/com.vercel.cli", "/b/com.vercel.cli", "/h/.now",
			"/h/.local/share/now", "/a/now", "/b/now",
		}},
		{"windows", "windows", map[string]string{"APPDATA": "/appdata"}, []string{
			"/appdata/com.vercel.cli/Data", "/appdata/xdg.data/com.vercel.cli", "/h/.now", "/appdata/now/Data",
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var want []string
			for _, p := range tc.want {
				want = append(want, filepath.FromSlash(p))
			}
			equal(t, want, testSources(filepath.FromSlash("/h"), tc.goos, tc.env).cliGlobalDirs())
		})
	}
}

func TestCLIToken(t *testing.T) {
	t.Run("no Vercel CLI directory means no token", func(t *testing.T) {
		// Synthetic: a machine without the Vercel CLI.
		got, err := testSources(t.TempDir(), "linux", nil).cliToken()
		noError(t, err)
		equal(t, "", got)
	})

	t.Run("an unexpired login is used", func(t *testing.T) {
		// Measured: see measuredAuthJSON.
		home := t.TempDir()
		writeFile(t, filepath.Join(home, "Library", "Application Support", "com.vercel.cli", "auth.json"), measuredAuthJSON)
		got, err := testSources(home, "darwin", nil).cliToken()
		noError(t, err)
		equal(t, "cli-token", got)
	})

	t.Run("an expired login is an error that says how to renew it", func(t *testing.T) {
		// Synthetic: expiresAt one second before now.
		home := t.TempDir()
		writeFile(t, filepath.Join(home, ".local", "share", "com.vercel.cli", "auth.json"),
			`{"token":"old","refreshToken":"r","expiresAt":1797796799}`)
		got, err := testSources(home, "linux", nil).cliToken()
		wantErrContains(t, err, "vercel whoami")
		equal(t, "", got)
	})

	t.Run("a login that expires now is still valid", func(t *testing.T) {
		// Synthetic: the Vercel CLI treats expiresAt >= now as valid.
		home := t.TempDir()
		writeFile(t, filepath.Join(home, ".local", "share", "com.vercel.cli", "auth.json"),
			`{"token":"edge","expiresAt":1797796800}`)
		got, err := testSources(home, "linux", nil).cliToken()
		noError(t, err)
		equal(t, "edge", got)
	})

	t.Run("a token without expiresAt does not expire", func(t *testing.T) {
		// Synthetic: auth.json of a classic token login.
		home := t.TempDir()
		writeFile(t, filepath.Join(home, ".now", "auth.json"), "\uFEFF"+`{"token":"classic"}`)
		got, err := testSources(home, "linux", nil).cliToken()
		noError(t, err)
		equal(t, "classic", got)
	})

	t.Run("only the first existing directory is read", func(t *testing.T) {
		// Synthetic: the Vercel CLI uses the current directory and ignores ~/.now.
		home := t.TempDir()
		writeFile(t, filepath.Join(home, ".local", "share", "com.vercel.cli", "config.json"), `{}`)
		writeFile(t, filepath.Join(home, ".now", "auth.json"), `{"token":"legacy"}`)
		got, err := testSources(home, "linux", nil).cliToken()
		noError(t, err)
		equal(t, "", got)
	})

	t.Run("a login in the keyring is an error", func(t *testing.T) {
		// Synthetic: with credStorage keyring the Vercel CLI deletes auth.json.
		home := t.TempDir()
		writeFile(t, filepath.Join(home, ".local", "share", "com.vercel.cli", "config.json"), `{"credStorage":"keyring"}`)
		_, err := testSources(home, "linux", nil).cliToken()
		wantErrContains(t, err, "keyring")
	})

	t.Run("VERCEL_TOKEN_STORAGE overrides config.json", func(t *testing.T) {
		// Synthetic: the variable wins over the file, as in the Vercel CLI.
		home := t.TempDir()
		writeFile(t, filepath.Join(home, ".local", "share", "com.vercel.cli", "config.json"), `{"credStorage":"file"}`)
		_, err := testSources(home, "linux", map[string]string{envTokenStorage: "auto"}).cliToken()
		wantErrContains(t, err, "keyring")

		got, err := testSources(home, "linux", nil).cliToken()
		noError(t, err)
		equal(t, "", got)
	})

	t.Run("a malformed auth.json is an error that does not quote it", func(t *testing.T) {
		// Synthetic: a truncated file.
		home := t.TempDir()
		writeFile(t, filepath.Join(home, ".local", "share", "com.vercel.cli", "auth.json"), `{"token":"secret-value`)
		_, err := testSources(home, "linux", nil).cliToken()
		wantErrContains(t, err, "cannot parse")
		if strings.Contains(err.Error(), "secret-value") {
			t.Errorf("error quotes the token: %v", err)
		}
	})
}
