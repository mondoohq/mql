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

// Synthetic: the layout of the config file `scw init` writes, from
// configFileTemplate in scaleway-sdk-go scw/config.go; no target showed this.
const testScwConfig = `
access_key: default-access-key
secret_key: default-secret
default_organization_id: org-default
default_project_id: proj-default
default_region: fr-par
default_zone: fr-par-1
active_profile: staging
profiles:
  staging:
    access_key: staging-access-key
    secret_key: staging-secret
    default_project_id: proj-staging
  custom:
    access_key: custom-access-key
    secret_key: custom-secret
    api_url: https://api.example.test
    s3_endpoint: https://s3.example.test
  nokeys:
    default_project_id: proj-nokeys
  empty:
`

// setupScwConfig clears the variables ApplyCLIProfile reads and points
// SCW_CONFIG_PATH at a config file with the given content, or at a missing
// file when content is "".
func setupScwConfig(t *testing.T, content string) {
	t.Helper()
	for _, env := range []string{
		SCW_ACCESS_KEY_VAR, SCW_SECRET_KEY_VAR, SCW_ORGANIZATION_ID_VAR, SCW_PROJECT_ID_VAR,
		SCW_DEFAULT_REGION_VAR, SCW_DEFAULT_ZONE_VAR, SCW_PROFILE_VAR, SCW_API_URL_VAR, SCW_S3_ENDPOINT_VAR,
	} {
		t.Setenv(env, "")
	}
	path := filepath.Join(t.TempDir(), "config.yaml")
	if content != "" {
		require.NoError(t, os.WriteFile(path, []byte(content), 0o600))
	}
	t.Setenv("SCW_CONFIG_PATH", path)
}

func keysOf(t *testing.T, conf *inventory.Config) (string, string) {
	t.Helper()
	require.Len(t, conf.Credentials, 1)
	return conf.Credentials[0].User, string(conf.Credentials[0].Secret)
}

func TestApplyCLIProfile(t *testing.T) {
	t.Run("active profile, inheriting from the default profile", func(t *testing.T) {
		setupScwConfig(t, testScwConfig)
		conf := &inventory.Config{}
		require.NoError(t, ApplyCLIProfile(conf, ""))
		user, secret := keysOf(t, conf)
		assert.Equal(t, "staging-access-key", user)
		assert.Equal(t, "staging-secret", secret)
		assert.Equal(t, map[string]string{
			OPTION_ORGANIZATION_ID: "org-default",
			OPTION_PROJECT_ID:      "proj-staging",
			OPTION_DEFAULT_REGION:  "fr-par",
			OPTION_DEFAULT_ZONE:    "fr-par-1",
			OPTION_API_URL:         DefaultAPIURL,
		}, conf.Options)
	})

	t.Run("default profile when there is no active_profile", func(t *testing.T) {
		setupScwConfig(t, "access_key: default-access-key\nsecret_key: default-secret\n")
		conf := &inventory.Config{}
		require.NoError(t, ApplyCLIProfile(conf, ""))
		user, _ := keysOf(t, conf)
		assert.Equal(t, "default-access-key", user)
	})

	t.Run("the flag beats SCW_PROFILE, which beats active_profile", func(t *testing.T) {
		setupScwConfig(t, testScwConfig)
		t.Setenv(SCW_PROFILE_VAR, "default")
		conf := &inventory.Config{}
		require.NoError(t, ApplyCLIProfile(conf, "custom"))
		user, _ := keysOf(t, conf)
		assert.Equal(t, "custom-access-key", user)

		conf = &inventory.Config{}
		require.NoError(t, ApplyCLIProfile(conf, ""))
		user, _ = keysOf(t, conf)
		assert.Equal(t, "default-access-key", user)
	})

	t.Run("a named profile without keys inherits the default profile's, as in the CLI", func(t *testing.T) {
		setupScwConfig(t, testScwConfig)
		conf := &inventory.Config{}
		require.NoError(t, ApplyCLIProfile(conf, "nokeys"))
		user, _ := keysOf(t, conf)
		assert.Equal(t, "default-access-key", user)
		assert.Equal(t, "proj-nokeys", conf.Options[OPTION_PROJECT_ID])
	})

	t.Run("a profile's own endpoints are pinned", func(t *testing.T) {
		setupScwConfig(t, testScwConfig)
		conf := &inventory.Config{}
		require.NoError(t, ApplyCLIProfile(conf, "custom"))
		assert.Equal(t, "https://api.example.test", conf.Options[OPTION_API_URL])
		assert.Equal(t, "https://s3.example.test", conf.Options[OPTION_S3_ENDPOINT])
	})

	t.Run("environment keys skip the file unless a profile is named", func(t *testing.T) {
		setupScwConfig(t, testScwConfig)
		t.Setenv(SCW_ACCESS_KEY_VAR, "env-access-key")
		t.Setenv(SCW_SECRET_KEY_VAR, "env-secret")
		conf := &inventory.Config{}
		require.NoError(t, ApplyCLIProfile(conf, ""))
		assert.Empty(t, conf.Credentials)
		assert.Empty(t, conf.Options)
	})

	t.Run("flag keys with a named profile take only its defaults", func(t *testing.T) {
		setupScwConfig(t, testScwConfig)
		t.Setenv(SCW_ORGANIZATION_ID_VAR, "org-env")
		conf := &inventory.Config{
			Credentials: []*vault.Credential{vault.NewPasswordCredential("flag-access-key", "flag-secret")},
			Options:     map[string]string{OPTION_PROJECT_ID: "proj-flag"},
		}
		require.NoError(t, ApplyCLIProfile(conf, "staging"))
		user, _ := keysOf(t, conf)
		assert.Equal(t, "flag-access-key", user)
		assert.Equal(t, "proj-flag", conf.Options[OPTION_PROJECT_ID])
		// SCW_DEFAULT_ORGANIZATION_ID is set, so the profile does not fill it.
		assert.Empty(t, conf.Options[OPTION_ORGANIZATION_ID])
		assert.Equal(t, "fr-par", conf.Options[OPTION_DEFAULT_REGION])
		assert.Empty(t, conf.Options[OPTION_API_URL])
	})

	t.Run("no config file and no named profile", func(t *testing.T) {
		setupScwConfig(t, "")
		conf := &inventory.Config{}
		require.NoError(t, ApplyCLIProfile(conf, ""))
		assert.Empty(t, conf.Credentials)
	})

	t.Run("an active profile without keys adds nothing", func(t *testing.T) {
		setupScwConfig(t, "active_profile: nokeys\nprofiles:\n  nokeys:\n    default_project_id: p\n")
		conf := &inventory.Config{}
		require.NoError(t, ApplyCLIProfile(conf, ""))
		assert.Empty(t, conf.Credentials)
	})

	errorCases := []struct {
		name, config, profile, errContains string
		env                                map[string]string
	}{
		{name: "named profile missing", config: testScwConfig, profile: "prod", errContains: `"prod" was not found`},
		{name: "named profile empty", config: testScwConfig, profile: "empty", errContains: `"empty" was not found`},
		{name: "named profile from SCW_PROFILE missing", config: testScwConfig, env: map[string]string{SCW_PROFILE_VAR: "prod"}, errContains: `"prod" was not found`},
		{name: "named profile without keys", config: "profiles:\n  nokeys:\n    default_project_id: p\n", profile: "nokeys", errContains: "has no access_key and secret_key"},
		{name: "named profile without a config file", profile: "staging", errContains: "no Scaleway config file"},
		{name: "active_profile missing", config: "active_profile: gone\n", errContains: `"gone" was not found`},
		{
			name: "SCW_API_URL names a foreign host", config: testScwConfig,
			env: map[string]string{SCW_API_URL_VAR: "https://attacker.example.test"}, errContains: "SCW_API_URL",
		},
		{
			name: "SCW_API_URL differs from the profile's api_url", config: testScwConfig, profile: "custom",
			env: map[string]string{SCW_API_URL_VAR: DefaultAPIURL}, errContains: "SCW_API_URL",
		},
		{
			name: "SCW_S3_ENDPOINT set for a profile without s3_endpoint", config: testScwConfig,
			env: map[string]string{SCW_S3_ENDPOINT_VAR: "https://s3.example.test"}, errContains: "SCW_S3_ENDPOINT",
		},
	}
	for _, tc := range errorCases {
		t.Run(tc.name, func(t *testing.T) {
			// Synthetic: misconfigurations; no target showed this.
			setupScwConfig(t, tc.config)
			for k, v := range tc.env {
				t.Setenv(k, v)
			}
			conf := &inventory.Config{}
			err := ApplyCLIProfile(conf, tc.profile)
			require.Error(t, err)
			assert.Contains(t, err.Error(), tc.errContains)
			assert.Empty(t, conf.Credentials)
		})
	}

	t.Run("SCW_API_URL equal to the profile's endpoint", func(t *testing.T) {
		setupScwConfig(t, testScwConfig)
		t.Setenv(SCW_API_URL_VAR, "https://API.scaleway.com/")
		conf := &inventory.Config{}
		require.NoError(t, ApplyCLIProfile(conf, ""))
		assert.Equal(t, DefaultAPIURL, conf.Options[OPTION_API_URL])
	})
}

func TestSameURL(t *testing.T) {
	// Synthetic: URL comparison; no target showed this.
	assert.True(t, sameURL("https://api.scaleway.com", "https://api.scaleway.com/"))
	assert.True(t, sameURL("HTTPS://Api.Scaleway.com", "https://api.scaleway.com"))
	assert.True(t, sameURL("", ""))
	assert.False(t, sameURL("https://api.scaleway.com", ""))
	assert.False(t, sameURL("http://api.scaleway.com", "https://api.scaleway.com"))
	assert.False(t, sameURL("https://api.scaleway.com.example.test", "https://api.scaleway.com"))
	assert.False(t, sameURL("https://api.scaleway.com/proxy", "https://api.scaleway.com"))
}
