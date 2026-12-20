// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package provider

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/llx"
)

func testSources(t *testing.T, env map[string]string, file string) settingsSources {
	t.Helper()
	path := filepath.Join(t.TempDir(), ".okta", "okta.yaml")
	if file != "" {
		require.NoError(t, os.MkdirAll(filepath.Dir(path), 0o700))
		require.NoError(t, os.WriteFile(path, []byte(file), 0o600))
	}
	return settingsSources{
		getenv:     func(k string) string { return env[k] },
		configPath: func() string { return path },
	}
}

func testFlags(kv ...string) map[string]*llx.Primitive {
	res := map[string]*llx.Primitive{}
	for i := 0; i+1 < len(kv); i += 2 {
		res[kv[i]] = llx.StringPrimitive(kv[i+1])
	}
	return res
}

// Synthetic: token precedence across the flag and every environment name.
func TestResolveSettingsTokenPrecedence(t *testing.T) {
	all := map[string]string{
		envOrgName:         "dev-1",
		envAPIToken:        "terraform",
		envClientToken:     "sdk",
		envDeprecatedToken: "legacy",
	}
	tests := []struct {
		name  string
		flags map[string]*llx.Primitive
		drop  []string
		want  string
	}{
		{name: "flag wins", flags: testFlags("token", "flag"), want: "flag"},
		{name: "terraform name", want: "terraform"},
		{name: "sdk name", drop: []string{envAPIToken}, want: "sdk"},
		{name: "deprecated name", drop: []string{envAPIToken, envClientToken}, want: "legacy"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			env := map[string]string{}
			for k, v := range all {
				env[k] = v
			}
			for _, k := range tt.drop {
				delete(env, k)
			}
			res, err := testSources(t, env, "").resolveSettings(tt.flags)
			require.NoError(t, err)
			assert.Equal(t, tt.want, res.token)
			assert.Equal(t, authModeSSWS, res.authorizationMode)
		})
	}
}

// Synthetic: the organization from the flag, the Terraform names and the SDK's org URL.
func TestResolveSettingsOrganization(t *testing.T) {
	tests := []struct {
		name  string
		flags map[string]*llx.Primitive
		env   map[string]string
		want  string
	}{
		{name: "flag", flags: testFlags("organization", "flag.okta.com"), env: map[string]string{envOrgName: "dev-1"}, want: "flag.okta.com"},
		{name: "org name defaults to okta.com", env: map[string]string{envOrgName: "dev-1"}, want: "dev-1.okta.com"},
		{name: "org name and base url", env: map[string]string{envOrgName: "dev-1", envBaseURL: "oktapreview.com"}, want: "dev-1.oktapreview.com"},
		{name: "org name over org url", env: map[string]string{envOrgName: "dev-1", envClientOrgURL: "https://dev-2.okta.com"}, want: "dev-1.okta.com"},
		{name: "sdk org url", env: map[string]string{envClientOrgURL: "https://dev-2.okta.com/"}, want: "dev-2.okta.com"},
		{name: "base url alone is ignored", env: map[string]string{envBaseURL: "okta.com", envClientOrgURL: "dev-3.okta.com"}, want: "dev-3.okta.com"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			tt.env[envAPIToken] = "token"
			res, err := testSources(t, tt.env, "").resolveSettings(tt.flags)
			require.NoError(t, err)
			assert.Equal(t, tt.want, res.organization)
		})
	}
}

// Synthetic: no organization anywhere, which used to pass "." on to the connection.
func TestResolveSettingsNoOrganization(t *testing.T) {
	_, err := testSources(t, map[string]string{envAPIToken: "token", envBaseURL: "okta.com"}, "").resolveSettings(nil)
	assert.ErrorContains(t, err, "requires an organization")
}

// Synthetic: no credential anywhere.
func TestResolveSettingsNoCredentials(t *testing.T) {
	_, err := testSources(t, map[string]string{envOrgName: "dev-1"}, "").resolveSettings(nil)
	assert.ErrorContains(t, err, "no okta credentials provided")
}

// Synthetic: service app values from the SDK's environment names.
func TestResolveSettingsServiceAppFromSDKEnv(t *testing.T) {
	env := map[string]string{
		envClientOrgURL: "https://dev-1.okta.com",
		envClientMode:   "PrivateKey",
		envClientID:     "0oa1",
		envClientKey:    "-----BEGIN PRIVATE KEY-----\nabc\n-----END PRIVATE KEY-----",
		envClientKeyID:  "kid1",
		envClientScopes: "okta.users.read,okta.groups.read",
		envClientToken:  "unused",
	}
	res, err := testSources(t, env, "").resolveSettings(nil)
	require.NoError(t, err)
	assert.Equal(t, authModePrivateKey, res.authorizationMode)
	assert.Equal(t, "0oa1", res.clientID)
	assert.Equal(t, "kid1", res.privateKeyID)
	assert.Equal(t, "okta.users.read,okta.groups.read", res.scopes)
	assert.Equal(t, "dev-1.okta.com", res.organization)
}

// Synthetic: the Terraform name of each service app value wins over the SDK name.
func TestResolveSettingsServiceAppTerraformWins(t *testing.T) {
	env := map[string]string{
		envOrgName:      "dev-1",
		envAPIClientID:  "tf-client",
		envClientID:     "sdk-client",
		envAPIKey:       "tf-key",
		envClientKey:    "sdk-key",
		envAPIKeyID:     "tf-kid",
		envClientKeyID:  "sdk-kid",
		envAPIScopes:    "tf.scope",
		envClientScopes: "sdk.scope",
	}
	res, err := testSources(t, env, "").resolveSettings(nil)
	require.NoError(t, err)
	assert.Equal(t, authModePrivateKey, res.authorizationMode)
	assert.Equal(t, "tf-client", res.clientID)
	assert.Equal(t, "tf-key", res.privateKey)
	assert.Equal(t, "tf-kid", res.privateKeyID)
	assert.Equal(t, "tf.scope", res.scopes)
}

// Synthetic: the authorization mode picks between a token and a key that are both set.
func TestResolveSettingsAuthorizationMode(t *testing.T) {
	base := map[string]string{envOrgName: "dev-1", envAPIToken: "token", envAPIKey: "key"}

	res, err := testSources(t, base, "").resolveSettings(nil)
	require.NoError(t, err)
	assert.Equal(t, authModePrivateKey, res.authorizationMode, "a key wins without a mode")

	env := map[string]string{envClientMode: "ssws"}
	for k, v := range base {
		env[k] = v
	}
	res, err = testSources(t, env, "").resolveSettings(nil)
	require.NoError(t, err)
	assert.Equal(t, authModeSSWS, res.authorizationMode)

	env[envClientMode] = "Bearer"
	_, err = testSources(t, env, "").resolveSettings(nil)
	assert.ErrorContains(t, err, `"Bearer" is not supported`)

	env[envClientMode] = "PrivateKey"
	delete(env, envAPIKey)
	_, err = testSources(t, env, "").resolveSettings(nil)
	assert.ErrorContains(t, err, "requires a private key")

	// A --token flag is an explicit choice over the mode in the environment.
	res, err = testSources(t, env, "").resolveSettings(testFlags("token", "flag"))
	require.NoError(t, err)
	assert.Equal(t, authModeSSWS, res.authorizationMode)
	assert.Equal(t, "flag", res.token)
}

// Synthetic: okta.yaml in the layout the Okta Go SDK documents, used when
// neither flags nor environment have a credential.
func TestResolveSettingsConfigFileToken(t *testing.T) {
	file := `okta:
  client:
    orgUrl: https://dev-9.okta.com
    token: file-token
`
	res, err := testSources(t, map[string]string{}, file).resolveSettings(nil)
	require.NoError(t, err)
	assert.Equal(t, "dev-9.okta.com", res.organization)
	assert.Equal(t, "file-token", res.token)
	assert.Equal(t, authModeSSWS, res.authorizationMode)
}

// Synthetic: a service app in okta.yaml, scopes as a YAML list.
func TestResolveSettingsConfigFileServiceApp(t *testing.T) {
	file := `okta:
  client:
    orgUrl: https://dev-9.okta.com
    authorizationMode: PrivateKey
    clientId: 0oa9
    privateKeyId: kid9
    scopes:
      - okta.users.read
      - okta.apps.read
    privateKey: |
      -----BEGIN PRIVATE KEY-----
      abc
      -----END PRIVATE KEY-----
`
	res, err := testSources(t, map[string]string{}, file).resolveSettings(nil)
	require.NoError(t, err)
	assert.Equal(t, authModePrivateKey, res.authorizationMode)
	assert.Equal(t, "0oa9", res.clientID)
	assert.Equal(t, "kid9", res.privateKeyID)
	assert.Equal(t, "okta.users.read,okta.apps.read", res.scopes)
	assert.Contains(t, res.privateKey, "-----BEGIN PRIVATE KEY-----")
}

// Synthetic: an environment token keeps the file's credentials out, but the
// file still supplies the organization.
func TestResolveSettingsConfigFileOnlyFillsOrganization(t *testing.T) {
	file := `okta:
  client:
    orgUrl: https://dev-9.okta.com
    authorizationMode: PrivateKey
    privateKey: file-key
    token: file-token
`
	res, err := testSources(t, map[string]string{envAPIToken: "env-token"}, file).resolveSettings(nil)
	require.NoError(t, err)
	assert.Equal(t, "dev-9.okta.com", res.organization)
	assert.Equal(t, "env-token", res.token)
	assert.Empty(t, res.privateKey)
	assert.Equal(t, authModeSSWS, res.authorizationMode)
}

// Synthetic: a file that does not parse is reported, not skipped.
func TestResolveSettingsConfigFileMalformed(t *testing.T) {
	_, err := testSources(t, map[string]string{}, "okta: [").resolveSettings(nil)
	assert.ErrorContains(t, err, "cannot parse okta config")
}

// Synthetic: org URL shapes.
func TestOrganizationFromURL(t *testing.T) {
	tests := map[string]string{
		"":                               "",
		"https://dev-1.okta.com":         "dev-1.okta.com",
		"https://dev-1.okta.com/":        "dev-1.okta.com",
		" dev-1.oktapreview.com ":        "dev-1.oktapreview.com",
		"https://login.example.com:8443": "login.example.com:8443",
	}
	for in, want := range tests {
		got, err := organizationFromURL(in)
		require.NoError(t, err, in)
		assert.Equal(t, want, got, in)
	}
	_, err := organizationFromURL("https://")
	assert.Error(t, err)
}

// Synthetic: a credential from okta.yaml never goes to an org that came from
// a flag or a variable.
func TestResolveSettingsConfigFileForeignOrganization(t *testing.T) {
	file := `okta:
  client:
    orgUrl: https://dev-9.okta.com
    token: file-token
`
	_, err := testSources(t, map[string]string{}, file).resolveSettings(testFlags("organization", "other.okta.com"))
	assert.ErrorContains(t, err, "belong to dev-9.okta.com, not other.okta.com")

	_, err = testSources(t, map[string]string{envOrgName: "other"}, file).resolveSettings(nil)
	assert.ErrorContains(t, err, "belong to dev-9.okta.com, not other.okta.com")

	res, err := testSources(t, map[string]string{}, file).resolveSettings(testFlags("organization", "DEV-9.okta.com"))
	require.NoError(t, err)
	assert.Equal(t, "file-token", res.token)
}

// Synthetic: a credential in okta.yaml without the org it belongs to is refused.
func TestResolveSettingsConfigFileNoOrgURL(t *testing.T) {
	file := `okta:
  client:
    token: file-token
`
	_, err := testSources(t, map[string]string{envOrgName: "dev-1"}, file).resolveSettings(nil)
	assert.ErrorContains(t, err, "no okta.client.orgUrl")
}
