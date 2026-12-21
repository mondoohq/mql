// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package connection

import (
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Synthetic: the shape of bk.yaml follows fileConfig in
// internal/config/config.go of github.com/buildkite/cli; no bk login on the
// test machine. "legacy" has a token in the file, as older bk releases wrote
// it; "keyring-org" is listed without one, as current releases write it.
const bkYAML = `selected_org: legacy
organizations:
  legacy:
    api_token: legacy-file-token
  other:
    api_token: other-file-token
  keyring-org: {}
no_pager: true
`

func writeBkConfig(t *testing.T, content string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "bk.yaml")
	require.NoError(t, os.WriteFile(path, []byte(content), 0o600))
	return path
}

func testSources(env map[string]string, path string) credentialSources {
	return credentialSources{
		getenv:       func(k string) string { return env[k] },
		bkConfigPath: func() string { return path },
	}
}

func TestResolveCLICredentials(t *testing.T) {
	cfgPath := writeBkConfig(t, bkYAML)
	missing := filepath.Join(t.TempDir(), "bk.yaml")

	tests := []struct {
		name      string
		env       map[string]string
		path      string
		org       string
		token     string
		wantOrg   string
		wantToken string
		wantErr   string
	}{
		{
			name: "flags win over env and bk", path: cfgPath,
			env: map[string]string{EnvOrganizationSlug: "env-org", EnvAPIToken: "env-token"},
			org: "flag-org", token: "flag-token",
			wantOrg: "flag-org", wantToken: "flag-token",
		},
		{
			name: "env wins over bk", path: cfgPath,
			env:     map[string]string{EnvOrganizationSlug: "env-org", EnvAPIToken: "env-token"},
			wantOrg: "env-org", wantToken: "env-token",
		},
		{
			name: "organization slug variable wins over the terraform fallback", path: missing,
			env:     map[string]string{EnvOrganizationSlug: "slug-org", EnvOrganization: "tf-org"},
			wantOrg: "slug-org",
		},
		{
			name: "terraform organization variable", path: missing,
			env:     map[string]string{EnvOrganization: "tf-org"},
			wantOrg: "tf-org",
		},
		{
			name: "bk selected organization and its token", path: cfgPath,
			wantOrg: "legacy", wantToken: "legacy-file-token",
		},
		{
			name: "named organization uses its own bk token", path: cfgPath,
			org:     "other",
			wantOrg: "other", wantToken: "other-file-token",
		},
		{
			name: "env organization uses its own bk token", path: cfgPath,
			env:     map[string]string{EnvOrganizationSlug: "other"},
			wantOrg: "other", wantToken: "other-file-token",
		},
		{
			name: "named organization unknown to bk gets no token", path: cfgPath,
			org:     "unknown",
			wantOrg: "unknown", wantToken: "",
		},
		{
			name: "env token with bk selected organization", path: cfgPath,
			env:     map[string]string{EnvAPIToken: "env-token"},
			wantOrg: "legacy", wantToken: "env-token",
		},
		{
			name: "organization whose token bk keeps in the credential store", path: cfgPath,
			org:     "keyring-org",
			wantErr: "OS credential store",
		},
		{
			name: "no bk config", path: missing,
			wantOrg: "", wantToken: "",
		},
		{
			name: "malformed bk config", path: writeBkConfig(t, "selected_org: [unterminated"),
			wantErr: "cannot parse bk CLI config",
		},
		{
			name: "bk config not read when flags supply everything", path: writeBkConfig(t, "selected_org: [unterminated"),
			org: "flag-org", token: "flag-token",
			wantOrg: "flag-org", wantToken: "flag-token",
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			org, token, err := testSources(tc.env, tc.path).resolve(tc.org, tc.token)
			if tc.wantErr != "" {
				require.Error(t, err)
				assert.Contains(t, err.Error(), tc.wantErr)
				assert.Empty(t, token)
				return
			}
			require.NoError(t, err)
			assert.Equal(t, tc.wantOrg, org)
			assert.Equal(t, tc.wantToken, token)
		})
	}
}

func TestBkConfigPath(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("bk uses %AppData% on Windows")
	}
	// Synthetic: bk's lookup order from configFile in internal/config/config.go.
	xdg := t.TempDir()
	t.Setenv("XDG_CONFIG_HOME", xdg)
	assert.Equal(t, filepath.Join(xdg, "bk.yaml"), bkConfigPath())

	home := t.TempDir()
	t.Setenv("XDG_CONFIG_HOME", "")
	t.Setenv("HOME", home)
	assert.Equal(t, filepath.Join(home, ".config", "bk.yaml"), bkConfigPath())
}
