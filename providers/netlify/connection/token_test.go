// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package connection

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestTokenFromEnv(t *testing.T) {
	// Synthetic: precedence between the vendor and deprecated variables.
	tests := []struct {
		name      string
		env       map[string]string
		wantToken string
		wantName  string
	}{
		{"none set", map[string]string{}, "", ""},
		{"cli variable wins", map[string]string{EnvAuthToken: "cli", EnvAPIToken: "tf", EnvDeprecatedToken: "old"}, "cli", EnvAuthToken},
		{"terraform variable before deprecated", map[string]string{EnvAPIToken: "tf", EnvDeprecatedToken: "old"}, "tf", EnvAPIToken},
		{"deprecated variable last", map[string]string{EnvDeprecatedToken: "old"}, "old", EnvDeprecatedToken},
		{"whitespace is unset", map[string]string{EnvAuthToken: "  ", EnvDeprecatedToken: "old"}, "old", EnvDeprecatedToken},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			token, name := tokenFromEnv(func(k string) string { return tt.env[k] })
			if token != tt.wantToken || name != tt.wantName {
				t.Errorf("tokenFromEnv() = (%q, %q), want (%q, %q)", token, name, tt.wantToken, tt.wantName)
			}
		})
	}
}

func TestCLILoginConfigPaths(t *testing.T) {
	home := filepath.Join("home", "user")
	tests := []struct {
		name    string
		goos    string
		env     map[string]string
		current string
	}{
		// Synthetic: env-paths("netlify", {suffix: ""}) config dir per OS.
		{"macos", "darwin", nil, filepath.Join(home, "Library", "Preferences", "netlify", "config.json")},
		{"linux default", "linux", nil, filepath.Join(home, ".config", "netlify", "config.json")},
		{"linux xdg", "linux", map[string]string{"XDG_CONFIG_HOME": "/xdg"}, filepath.Join("/xdg", "netlify", "config.json")},
		{"windows appdata", "windows", map[string]string{"APPDATA": "/appdata"}, filepath.Join("/appdata", "netlify", "Config", "config.json")},
		{"windows default", "windows", nil, filepath.Join(home, "AppData", "Roaming", "netlify", "Config", "config.json")},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			s := cliLoginSources{
				goos:    tt.goos,
				getenv:  func(k string) string { return tt.env[k] },
				homeDir: func() (string, error) { return home, nil },
			}
			current, legacy, err := s.configPaths()
			if err != nil {
				t.Fatal(err)
			}
			if current != tt.current {
				t.Errorf("current = %q, want %q", current, tt.current)
			}
			if want := filepath.Join(home, ".netlify", "config.json"); legacy != want {
				t.Errorf("legacy = %q, want %q", legacy, want)
			}
		})
	}
}

func TestCLILoginToken(t *testing.T) {
	loginToken := "login-token"
	legacyToken := "legacy-login-token"
	tests := []struct {
		name      string
		current   string
		legacy    string
		wantToken string
		wantErr   string
	}{
		// Synthetic: shape the CLI writes after `netlify login` with legacy storage.
		{"current user", `{"userId":"u1","users":{"u1":{"id":"u1","auth":{"token":"` + loginToken + `"}},"u2":{"auth":{"token":"other"}}}}`, "", loginToken, ""},
		// Synthetic: another user's token is never used for the current user.
		{"current user without token", `{"userId":"u1","users":{"u2":{"auth":{"token":"other"}}}}`, "", "", "OS keychain"},
		// Synthetic: keychain storage leaves the user entry without auth.token.
		{"token in keychain", `{"userId":"u1","users":{"u1":{"id":"u1","auth":{}}}}`, "", "", "OS keychain"},
		// Synthetic: `netlify logout` sets userId to null.
		{"logged out", `{"userId":null,"users":{"u1":{"auth":{"token":"` + loginToken + `"}}}}`, "", "", ""},
		{"no files", "", "", "", ""},
		// Synthetic: the legacy file fills in when the current one has no login.
		{"legacy only", "", `{"userId":"u1","users":{"u1":{"auth":{"token":"` + legacyToken + `"}}}}`, legacyToken, ""},
		// Synthetic: the current file overrides legacy keys, as the CLI's defaults merge does.
		{"current overrides legacy", `{"userId":"u2","users":{"u2":{"auth":{"token":"` + loginToken + `"}}}}`, `{"userId":"u1","users":{"u1":{"auth":{"token":"` + legacyToken + `"}}}}`, loginToken, ""},
		{"current logout overrides legacy", `{"userId":null}`, `{"userId":"u1","users":{"u1":{"auth":{"token":"` + legacyToken + `"}}}}`, "", ""},
		{"malformed", `{"userId":`, "", "", "cannot parse"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			home := t.TempDir()
			s := cliLoginSources{
				goos:    "linux",
				getenv:  func(string) string { return "" },
				homeDir: func() (string, error) { return home, nil },
			}
			current, legacy, _ := s.configPaths()
			for path, content := range map[string]string{current: tt.current, legacy: tt.legacy} {
				if content == "" {
					continue
				}
				if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			token, _, err := s.token()
			if tt.wantErr == "" && err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if tt.wantErr != "" && (err == nil || !strings.Contains(err.Error(), tt.wantErr)) {
				t.Fatalf("error = %v, want one containing %q", err, tt.wantErr)
			}
			if token != tt.wantToken {
				t.Errorf("token = %q, want %q", token, tt.wantToken)
			}
		})
	}
}

func TestCLILoginTokenWithoutHome(t *testing.T) {
	// Synthetic: no home directory, e.g. a container user without a passwd entry.
	s := cliLoginSources{
		goos:    "linux",
		getenv:  func(string) string { return "" },
		homeDir: func() (string, error) { return "", os.ErrNotExist },
	}
	if _, _, err := s.token(); err == nil || !strings.Contains(err.Error(), "cannot locate the Netlify CLI config") {
		t.Fatalf("error = %v, want one naming the missing config location", err)
	}
}
