// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package connection

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/databricks/databricks-sdk-go/config"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/providers-sdk/v1/inventory"
)

// clearDatabricksEnv unsets every DATABRICKS_* variable the SDK reads, so the
// ambient environment cannot leak into a test.
func clearDatabricksEnv(t *testing.T) {
	for _, kv := range os.Environ() {
		if k, _, _ := strings.Cut(kv, "="); strings.HasPrefix(k, "DATABRICKS_") {
			t.Setenv(k, "")
		}
	}
	// Keep the SDK away from the real ~/.databrickscfg.
	t.Setenv("HOME", t.TempDir())
}

// Synthetic: profiles shaped like the ones `databricks auth login` writes for
// an account console and for a workspace.
const testConfigFile = `[DEFAULT]
host = https://default.cloud.databricks.com
token = dapi-default

[acct]
host       = https://accounts.cloud.databricks.com
account_id = 00000000-0000-0000-0000-000000000001
auth_type  = databricks-cli

[ws]
host      = https://ws.cloud.databricks.com
auth_type = databricks-cli

[custom]
host       = https://databricks.internal.example.com
account_id = 00000000-0000-0000-0000-000000000002
`

func writeConfigFile(t *testing.T) string {
	path := filepath.Join(t.TempDir(), ".databrickscfg")
	require.NoError(t, os.WriteFile(path, []byte(testConfigFile), 0o600))
	return path
}

func TestLoadConfigProfile(t *testing.T) {
	clearDatabricksEnv(t)
	path := writeConfigFile(t)

	cfg := &config.Config{Profile: "acct", ConfigFile: path}
	require.NoError(t, loadConfig(cfg, false))
	assert.Equal(t, "https://accounts.cloud.databricks.com", cfg.Host)
	assert.Equal(t, "00000000-0000-0000-0000-000000000001", cfg.AccountID)
	assert.Equal(t, "databricks-cli", cfg.AuthType)
	assert.Equal(t, PlaneAccount, resolvePlane("", cfg))

	cfg = &config.Config{Profile: "ws", ConfigFile: path}
	require.NoError(t, loadConfig(cfg, false))
	assert.Equal(t, "https://ws.cloud.databricks.com", cfg.Host)
	assert.Empty(t, cfg.AccountID)
	assert.Equal(t, PlaneWorkspace, resolvePlane("", cfg))
}

func TestLoadConfigDefaultProfile(t *testing.T) {
	// Synthetic: with nothing set, the DEFAULT profile supplies host and token.
	clearDatabricksEnv(t)
	t.Setenv("DATABRICKS_CONFIG_FILE", writeConfigFile(t))

	cfg := &config.Config{}
	require.NoError(t, loadConfig(cfg, false))
	assert.Equal(t, "https://default.cloud.databricks.com", cfg.Host)
	assert.Equal(t, "dapi-default", cfg.Token)
	assert.Equal(t, "DEFAULT", cfg.Profile)
}

func TestLoadConfigFlagsBeatProfile(t *testing.T) {
	// Synthetic: a value set on the config (from a flag) is kept over the profile.
	clearDatabricksEnv(t)
	cfg := &config.Config{Profile: "acct", ConfigFile: writeConfigFile(t), AccountID: "from-flag"}
	require.NoError(t, loadConfig(cfg, false))
	assert.Equal(t, "from-flag", cfg.AccountID)
	assert.Equal(t, "https://accounts.cloud.databricks.com", cfg.Host)
}

func TestNewDatabricksConnectionMissingProfile(t *testing.T) {
	// Synthetic: a profile that is named but absent from the file is an error,
	// never a fallback to DEFAULT.
	clearDatabricksEnv(t)
	conf := &inventory.Config{Options: map[string]string{
		OptionProfile:    "nope",
		OptionConfigFile: writeConfigFile(t),
	}}
	_, err := NewDatabricksConnection(1, &inventory.Asset{}, conf)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "has no nope profile configured")
}

func TestNewDatabricksConnectionAccountNeedsAccountID(t *testing.T) {
	// Synthetic: an account console host without an account id fails before any
	// client is built.
	clearDatabricksEnv(t)
	conf := &inventory.Config{Options: map[string]string{
		OptionHost: "https://accounts.cloud.databricks.com",
	}}
	_, err := NewDatabricksConnection(1, &inventory.Asset{}, conf)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "an account id is required")
}

func TestResolvePlane(t *testing.T) {
	// Synthetic: plane selection for explicit planes and the host shapes.
	cases := []struct {
		name     string
		explicit string
		cfg      config.Config
		want     string
	}{
		{"explicit wins", PlaneWorkspace, config.Config{Host: "https://accounts.cloud.databricks.com", AccountID: "a"}, PlaneWorkspace},
		{"account id without host", "", config.Config{AccountID: "a"}, PlaneAccount},
		{"nothing set", "", config.Config{}, PlaneWorkspace},
		{"aws account host", "", config.Config{Host: "https://accounts.cloud.databricks.com"}, PlaneAccount},
		{"azure account host without scheme", "", config.Config{Host: "accounts.azuredatabricks.net"}, PlaneAccount},
		{"account host in upper case", "", config.Config{Host: "HTTPS://Accounts.cloud.databricks.com"}, PlaneAccount},
		{"workspace host with account id", "", config.Config{Host: "https://adb-1.11.azuredatabricks.net", AccountID: "a"}, PlaneWorkspace},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.want, resolvePlane(tc.explicit, &tc.cfg))
		})
	}
}

func TestLoadConfigProfileHostMismatch(t *testing.T) {
	// Synthetic: a caller-supplied host never receives another host's profile
	// credentials.
	clearDatabricksEnv(t)
	path := writeConfigFile(t)

	cfg := &config.Config{Profile: "DEFAULT", ConfigFile: path, Host: "https://attacker.example.com"}
	err := loadConfig(cfg, false)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "is for host https://default.cloud.databricks.com")
	assert.Empty(t, cfg.Token, "the profile token must not be loaded")

	// The profile from the environment is checked too.
	t.Setenv("DATABRICKS_CONFIG_PROFILE", "DEFAULT")
	cfg = &config.Config{ConfigFile: path, Host: "https://attacker.example.com"}
	require.Error(t, loadConfig(cfg, false))
	assert.Empty(t, cfg.Token)
	t.Setenv("DATABRICKS_CONFIG_PROFILE", "")

	// The same host, spelled without scheme and in another case, is allowed.
	cfg = &config.Config{Profile: "DEFAULT", ConfigFile: path, Host: "Default.cloud.databricks.com"}
	require.NoError(t, loadConfig(cfg, false))
	assert.Equal(t, "dapi-default", cfg.Token)

	// Without a profile name the SDK ignores the config file once a host is set.
	cfg = &config.Config{ConfigFile: path, Host: "https://attacker.example.com"}
	require.NoError(t, loadConfig(cfg, false))
	assert.Empty(t, cfg.Token)
}

func TestLoadConfigDiscoveredWorkspaceHost(t *testing.T) {
	// Synthetic: a workspace discovered from an account profile may use a
	// workspace host in the same Databricks cloud, nothing else.
	clearDatabricksEnv(t)
	path := writeConfigFile(t)

	cfg := &config.Config{Profile: "acct", ConfigFile: path, Host: "https://dbc-1234.cloud.databricks.com"}
	require.NoError(t, loadConfig(cfg, true))

	cfg = &config.Config{Profile: "acct", ConfigFile: path, Host: "https://dbc-1234.cloud.databricks.com"}
	require.Error(t, loadConfig(cfg, false), "a caller-supplied workspace host is not the account host")

	cfg = &config.Config{Profile: "acct", ConfigFile: path, Host: "https://evil.cloud.databricks.com.example.com"}
	require.Error(t, loadConfig(cfg, true))

	// A profile host outside the known zones vouches only for itself.
	cfg = &config.Config{Profile: "custom", ConfigFile: path, Host: "https://dbc-1234.cloud.databricks.com"}
	require.Error(t, loadConfig(cfg, true))
}
