// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package connection

import (
	"encoding/base64"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

var cliTestNow = time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)

// testJWT builds an unsigned token with the given claims. The provider never
// checks the signature, so a placeholder stands in for it.
func testJWT(t *testing.T, claims map[string]any) string {
	t.Helper()
	enc := base64.RawURLEncoding
	if _, ok := claims["iss"]; !ok {
		claims["iss"] = "https://iam.cloud.ibm.com/identity"
	}
	payload, err := json.Marshal(claims)
	require.NoError(t, err)
	return enc.EncodeToString([]byte(`{"alg":"RS256","typ":"JWT"}`)) + "." + enc.EncodeToString(payload) + ".sig"
}

func writeCLIConfig(t *testing.T, dir string, cfg map[string]any) string {
	t.Helper()
	require.NoError(t, os.MkdirAll(dir, 0o700))
	data, err := json.Marshal(cfg)
	require.NoError(t, err)
	path := filepath.Join(dir, "config.json")
	require.NoError(t, os.WriteFile(path, data, 0o600))
	return path
}

func testCLISources(env map[string]string, home string) cliSources {
	return cliSources{
		getenv:      func(k string) string { return env[k] },
		userHomeDir: func() (string, error) { return home, nil },
		now:         func() time.Time { return cliTestNow },
	}
}

func TestCLIConfigPath(t *testing.T) {
	home := t.TempDir()
	alt := t.TempDir()

	// Synthetic: no override and no ~/.ibmcloud, so the CLI's ~/.bluemix.
	p, err := testCLISources(nil, home).configPath()
	require.NoError(t, err)
	assert.Equal(t, filepath.Join(home, ".bluemix", "config.json"), p)

	// Synthetic: IBMCLOUD_HOME replaces the home directory.
	p, _ = testCLISources(map[string]string{EnvCLIHome: alt}, home).configPath()
	assert.Equal(t, filepath.Join(alt, ".bluemix", "config.json"), p)

	// Synthetic: BLUEMIX_HOME is honored only when IBMCLOUD_HOME is unset.
	p, _ = testCLISources(map[string]string{EnvCLIHomeLegacy: alt}, home).configPath()
	assert.Equal(t, filepath.Join(alt, ".bluemix", "config.json"), p)

	// Synthetic: an existing ~/.ibmcloud wins over ~/.bluemix.
	require.NoError(t, os.MkdirAll(filepath.Join(home, ".ibmcloud"), 0o700))
	p, _ = testCLISources(nil, home).configPath()
	assert.Equal(t, filepath.Join(home, ".ibmcloud", "config.json"), p)

	// Synthetic: IBMCLOUD_CONFIG_HOME names the config directory itself.
	p, _ = testCLISources(map[string]string{EnvCLIConfigHome: alt, EnvCLIHome: home}, home).configPath()
	assert.Equal(t, filepath.Join(alt, "config.json"), p)
}

func TestResolveCLILogin(t *testing.T) {
	valid := testJWT(t, map[string]any{
		"exp":     cliTestNow.Add(time.Hour).Unix(),
		"account": map[string]any{"bss": "acct-from-token"},
	})

	t.Run("no config", func(t *testing.T) {
		// Synthetic: the CLI was never used on this machine.
		login, err := testCLISources(nil, t.TempDir()).resolve()
		require.NoError(t, err)
		assert.Nil(t, login)
	})

	t.Run("logged out", func(t *testing.T) {
		// Measured: ~/.bluemix/config.json of a logged-out IBM Cloud CLI on
		// macOS, 2026-12-20: IAMToken and IAMRefreshToken are empty strings.
		home := t.TempDir()
		writeCLIConfig(t, filepath.Join(home, ".bluemix"), map[string]any{"IAMToken": "", "IAMRefreshToken": ""})
		login, err := testCLISources(nil, home).resolve()
		require.NoError(t, err)
		assert.Nil(t, login)
	})

	t.Run("valid session", func(t *testing.T) {
		// Synthetic: the CLI stores the token with its "Bearer " prefix.
		home := t.TempDir()
		path := writeCLIConfig(t, filepath.Join(home, ".bluemix"), map[string]any{
			"IAMToken": "Bearer " + valid,
		})
		login, err := testCLISources(nil, home).resolve()
		require.NoError(t, err)
		require.NotNil(t, login)
		assert.Equal(t, valid, login.Token)
		assert.Equal(t, "acct-from-token", login.AccountID)
		assert.Equal(t, cliTestNow.Add(time.Hour).Unix(), login.ExpiresAt.Unix())
		assert.Equal(t, path, login.Path)
	})

	t.Run("foreign IAM endpoint", func(t *testing.T) {
		// Synthetic: a session signed in to another IAM must not be sent to
		// IBM Cloud's endpoints, nor one whose token another issuer signed.
		for _, ep := range []string{"https://iam.test.cloud.ibm.com", "https://iam.cloud.ibm.com.evil.example", "http://iam.cloud.ibm.com"} {
			home := t.TempDir()
			writeCLIConfig(t, filepath.Join(home, ".bluemix"), map[string]any{"IAMToken": "Bearer " + valid, "IAMEndpoint": ep})
			_, err := testCLISources(nil, home).resolve()
			assert.ErrorContains(t, err, "not IBM Cloud's", ep)
		}
		home := t.TempDir()
		writeCLIConfig(t, filepath.Join(home, ".bluemix"), map[string]any{
			"IAMToken": testJWT(t, map[string]any{"iss": "https://iam.evil.example/identity", "exp": cliTestNow.Add(time.Hour).Unix(), "account": map[string]any{"bss": "a"}}),
		})
		_, err := testCLISources(nil, home).resolve()
		assert.ErrorContains(t, err, "not by IBM Cloud's IAM")
	})

	t.Run("IBM Cloud IAM endpoint", func(t *testing.T) {
		// Synthetic: the public and private IAM endpoints are accepted.
		for _, ep := range []string{"https://iam.cloud.ibm.com", "https://private.us-south.iam.cloud.ibm.com"} {
			home := t.TempDir()
			writeCLIConfig(t, filepath.Join(home, ".bluemix"), map[string]any{"IAMToken": "Bearer " + valid, "IAMEndpoint": ep})
			login, err := testCLISources(nil, home).resolve()
			require.NoError(t, err, ep)
			assert.Equal(t, valid, login.Token)
		}
	})

	t.Run("no account", func(t *testing.T) {
		// Synthetic: logged in, but no account targeted anywhere.
		home := t.TempDir()
		writeCLIConfig(t, filepath.Join(home, ".bluemix"), map[string]any{
			"IAMToken": testJWT(t, map[string]any{"exp": cliTestNow.Add(time.Hour).Unix()}),
		})
		_, err := testCLISources(nil, home).resolve()
		assert.ErrorContains(t, err, "ibmcloud target -c")
		assert.ErrorContains(t, err, home)
	})

	t.Run("expired", func(t *testing.T) {
		// Synthetic: the token expired, and one about to expire counts too.
		for _, exp := range []time.Time{cliTestNow.Add(-time.Minute), cliTestNow.Add(5 * time.Second)} {
			home := t.TempDir()
			writeCLIConfig(t, filepath.Join(home, ".bluemix"), map[string]any{
				"IAMToken": "Bearer " + testJWT(t, map[string]any{"exp": exp.Unix(), "account": map[string]any{"bss": "a"}}),
			})
			_, err := testCLISources(nil, home).resolve()
			assert.ErrorContains(t, err, "run `ibmcloud login`")
			assert.ErrorContains(t, err, "expired at")
		}
	})

	t.Run("no expiry", func(t *testing.T) {
		// Synthetic: a token without exp is refused rather than used blindly.
		home := t.TempDir()
		writeCLIConfig(t, filepath.Join(home, ".bluemix"), map[string]any{
			"IAMToken": testJWT(t, map[string]any{"account": map[string]any{"bss": "a"}}),
		})
		_, err := testCLISources(nil, home).resolve()
		assert.ErrorContains(t, err, "has no expiry")
	})

	t.Run("malformed", func(t *testing.T) {
		home := t.TempDir()
		// Synthetic: a token that is not a JWT.
		writeCLIConfig(t, filepath.Join(home, ".bluemix"), map[string]any{"IAMToken": "Bearer not-a-jwt"})
		_, err := testCLISources(nil, home).resolve()
		assert.ErrorContains(t, err, "unreadable IAM token")

		// Synthetic: a config file that is not JSON.
		require.NoError(t, os.WriteFile(filepath.Join(home, ".bluemix", "config.json"), []byte("{"), 0o600))
		_, err = testCLISources(nil, home).resolve()
		assert.ErrorContains(t, err, "cannot parse the IBM Cloud CLI config")
	})
}

func TestDecodeIAMToken(t *testing.T) {
	// Synthetic: claims are read from the payload segment.
	c, err := decodeIAMToken(testJWT(t, map[string]any{"exp": 42, "account": map[string]any{"bss": "b"}}))
	require.NoError(t, err)
	assert.Equal(t, int64(42), c.Expiry)
	assert.Equal(t, "b", c.Account.BSS)

	// Synthetic: wrong segment count, bad base64, bad JSON.
	for _, tok := range []string{"a.b", "a.!!!.c", "a." + base64.RawURLEncoding.EncodeToString([]byte("[")) + ".c"} {
		_, err := decodeIAMToken(tok)
		assert.Error(t, err, tok)
	}
}
