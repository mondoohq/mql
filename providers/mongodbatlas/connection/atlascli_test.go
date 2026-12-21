// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package connection

import (
	"encoding/base64"
	"os"
	"path/filepath"
	"strconv"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/providers-sdk/v1/inventory"
)

var testNow = time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)

func testSources(t *testing.T, config string, env map[string]string) atlasCLISources {
	t.Helper()
	path := filepath.Join(t.TempDir(), "atlascli", "config.toml")
	if config != "" {
		require.NoError(t, os.MkdirAll(filepath.Dir(path), 0o700))
		require.NoError(t, os.WriteFile(path, []byte(config), 0o600))
	}
	return atlasCLISources{
		getenv:     func(k string) string { return env[k] },
		configPath: func() (string, error) { return path, nil },
		now:        func() time.Time { return testNow },
	}
}

// fakeJWT builds an unsigned token with the given exp claim at runtime.
func fakeJWT(exp int64) string {
	enc := base64.RawURLEncoding
	header := enc.EncodeToString([]byte(`{"alg":"none","typ":"JWT"}`))
	payload := enc.EncodeToString([]byte(`{"sub":"user","exp":` + strconv.FormatInt(exp, 10) + `}`))
	return header + "." + payload + "." + enc.EncodeToString([]byte("signature"))
}

func TestResolveAtlasCLIProfile(t *testing.T) {
	// Synthetic: layout of a config.toml written by atlas CLI 1.x with the
	// keyring unavailable, so secrets sit in the file.
	apiKeys := `
version = 3
telemetry_enabled = false

[default]
  auth_type = "api_keys"
  org_id = "org-default"
  public_api_key = "public-default"
  private_api_key = "private-default"
  service = "cloud"

[work]
  auth_type = "service_account"
  client_id = "client-work"
  client_secret = "secret-work"
  ops_manager_url = "https://cloud-qa.mongodb.com/"
`

	t.Run("default profile", func(t *testing.T) {
		creds, err := testSources(t, apiKeys, nil).resolve("")
		require.NoError(t, err)
		require.NotNil(t, creds)
		assert.Equal(t, "default", creds.Profile)
		assert.Equal(t, "public-default", creds.PublicKey)
		assert.Equal(t, "private-default", creds.PrivateKey)
		assert.Equal(t, "org-default", creds.OrgID)
		assert.Empty(t, creds.BaseURL)
	})

	t.Run("profile flag, upper case, with own host", func(t *testing.T) {
		creds, err := testSources(t, apiKeys, nil).resolve("WORK")
		require.NoError(t, err)
		assert.Equal(t, "client-work", creds.ClientID)
		assert.Equal(t, "secret-work", creds.ClientSecret)
		assert.Empty(t, creds.PublicKey)
		assert.Equal(t, "https://cloud-qa.mongodb.com", creds.BaseURL)
	})

	t.Run("profile from env", func(t *testing.T) {
		creds, err := testSources(t, apiKeys, map[string]string{EnvMongoCLIProfile: "work"}).resolve("")
		require.NoError(t, err)
		assert.Equal(t, "work", creds.Profile)
	})

	t.Run("flag beats env", func(t *testing.T) {
		creds, err := testSources(t, apiKeys, map[string]string{EnvProfile: "work"}).resolve("default")
		require.NoError(t, err)
		assert.Equal(t, "default", creds.Profile)
	})

	t.Run("named profile missing", func(t *testing.T) {
		_, err := testSources(t, apiKeys, nil).resolve("other")
		assert.ErrorContains(t, err, `profile "other" not found`)
	})

	t.Run("named profile without config file", func(t *testing.T) {
		_, err := testSources(t, "", map[string]string{EnvProfile: "work"}).resolve("")
		assert.ErrorContains(t, err, "does not exist")
	})

	t.Run("no config file", func(t *testing.T) {
		creds, err := testSources(t, "", nil).resolve("")
		require.NoError(t, err)
		assert.Nil(t, creds)
	})

	t.Run("only profile is used without a name", func(t *testing.T) {
		creds, err := testSources(t, "[solo]\npublic_api_key = \"public-solo\"\nprivate_api_key = \"private-solo\"\n", nil).resolve("")
		require.NoError(t, err)
		assert.Equal(t, "solo", creds.Profile)
	})

	t.Run("no default among several profiles", func(t *testing.T) {
		creds, err := testSources(t, "[a]\npublic_api_key = \"x\"\nprivate_api_key = \"y\"\n[b]\norg_id = \"o\"\n", nil).resolve("")
		require.NoError(t, err)
		assert.Nil(t, creds)
	})

	t.Run("cloudgov service", func(t *testing.T) {
		creds, err := testSources(t, "[default]\nservice = \"cloudgov\"\npublic_api_key = \"x\"\nprivate_api_key = \"y\"\n", nil).resolve("")
		require.NoError(t, err)
		assert.Equal(t, "https://cloud.mongodbgov.com", creds.BaseURL)
	})

	t.Run("base_url alias", func(t *testing.T) {
		creds, err := testSources(t, "[default]\nbase_url = \"https://cloud-dev.mongodb.com\"\npublic_api_key = \"x\"\nprivate_api_key = \"y\"\n", nil).resolve("")
		require.NoError(t, err)
		assert.Equal(t, "https://cloud-dev.mongodb.com", creds.BaseURL)
	})

	t.Run("ops_manager_url that is not a URL", func(t *testing.T) {
		_, err := testSources(t, "[default]\nops_manager_url = \"cloud.example.com\"\npublic_api_key = \"x\"\nprivate_api_key = \"y\"\n", nil).resolve("")
		assert.ErrorContains(t, err, "not an http(s) URL")
	})

	t.Run("secrets in the keyring", func(t *testing.T) {
		// Synthetic: atlas CLI with a keyring keeps only these keys in the file.
		_, err := testSources(t, "version = 3\n[default]\nauth_type = \"api_keys\"\norg_id = \"o\"\nservice = \"cloud\"\n", nil).resolve("")
		assert.ErrorContains(t, err, "OS keyring")
	})

	t.Run("named profile without credentials", func(t *testing.T) {
		_, err := testSources(t, "[default]\norg_id = \"o\"\n", nil).resolve("default")
		assert.ErrorContains(t, err, "has no credentials")
	})

	t.Run("unnamed profile without credentials", func(t *testing.T) {
		creds, err := testSources(t, "[default]\norg_id = \"o\"\n", nil).resolve("")
		require.NoError(t, err)
		assert.Nil(t, creds)
	})

	t.Run("malformed file", func(t *testing.T) {
		_, err := testSources(t, "[default\n", nil).resolve("")
		assert.ErrorContains(t, err, "cannot parse")
	})
}

func TestResolveAtlasCLIProfileAccessToken(t *testing.T) {
	accessToken := fakeJWT(testNow.Add(time.Hour).Unix())
	expiredToken := fakeJWT(testNow.Add(-time.Hour).Unix())

	profile := func(token, expiry string) string {
		s := "[default]\nauth_type = \"user_account\"\naccess_token = \"" + token + "\"\nrefresh_token = \"refresh\"\n"
		if expiry != "" {
			s += "token_expiry = \"" + expiry + "\"\n"
		}
		return s
	}

	t.Run("unexpired by exp claim", func(t *testing.T) {
		creds, err := testSources(t, profile(accessToken, ""), nil).resolve("")
		require.NoError(t, err)
		assert.Equal(t, accessToken, creds.AccessToken)
	})

	t.Run("expired by exp claim", func(t *testing.T) {
		_, err := testSources(t, profile(expiredToken, ""), nil).resolve("")
		assert.ErrorContains(t, err, "atlas auth login")
	})

	t.Run("token_expiry overrides exp claim", func(t *testing.T) {
		_, err := testSources(t, profile(accessToken, testNow.Add(-time.Minute).Format(time.RFC3339)), nil).resolve("")
		assert.ErrorContains(t, err, "expired")

		creds, err := testSources(t, profile(expiredToken, testNow.Add(time.Hour).Format(time.RFC3339)), nil).resolve("")
		require.NoError(t, err)
		assert.Equal(t, expiredToken, creds.AccessToken)
	})

	t.Run("expires within a minute", func(t *testing.T) {
		_, err := testSources(t, profile(accessToken, testNow.Add(30*time.Second).Format(time.RFC3339)), nil).resolve("")
		assert.ErrorContains(t, err, "expired")
	})

	t.Run("not a JWT and no token_expiry", func(t *testing.T) {
		_, err := testSources(t, profile("opaque", ""), nil).resolve("")
		assert.ErrorContains(t, err, "expiry")
	})

	t.Run("service account profile ignores its cached access token", func(t *testing.T) {
		_, err := testSources(t, "[default]\nauth_type = \"service_account\"\naccess_token = \""+accessToken+"\"\n", nil).resolve("")
		assert.ErrorContains(t, err, "OS keyring")
	})
}

func TestAtlasCLICredentialsApply(t *testing.T) {
	t.Run("access token keeps the profile host", func(t *testing.T) {
		conf := &inventory.Config{Options: map[string]string{
			OptionBaseURL: "https://attacker.example.com",
			OptionOrgID:   "org-flag",
		}}
		creds := &AtlasCLICredentials{AccessToken: "access-token", BaseURL: "https://cloud-qa.mongodb.com", OrgID: "org-profile"}
		creds.Apply(conf)
		assert.Equal(t, "https://cloud-qa.mongodb.com", conf.Options[OptionBaseURL])
		assert.Equal(t, "org-flag", conf.Options[OptionOrgID])
		_, _, token := credentials(conf)
		assert.Equal(t, "access-token", token)
	})

	t.Run("default host drops a foreign base URL", func(t *testing.T) {
		conf := &inventory.Config{Options: map[string]string{OptionBaseURL: "https://attacker.example.com"}}
		(&AtlasCLICredentials{PublicKey: "public", PrivateKey: "private", OrgID: "org-profile"}).Apply(conf)
		_, ok := conf.Options[OptionBaseURL]
		assert.False(t, ok)
		assert.Equal(t, "org-profile", conf.Options[OptionOrgID])
		assert.Equal(t, "public", conf.Options[OptionPublicKey])
		priv, _, _ := credentials(conf)
		assert.Equal(t, "private", priv)
	})

	t.Run("service account", func(t *testing.T) {
		conf := &inventory.Config{}
		(&AtlasCLICredentials{ClientID: "client", ClientSecret: "secret"}).Apply(conf)
		assert.Equal(t, "client", conf.Options[OptionClientID])
		_, secret, _ := credentials(conf)
		assert.Equal(t, "secret", secret)
	})
}
