// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package connection

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func envMap(m map[string]string) func(string) string {
	return func(k string) string { return m[k] }
}

func TestResolveCredentials(t *testing.T) {
	loginUser, loginSecret := "login-user", "login-value"
	login := func() (Credentials, error) {
		return Credentials{Username: loginUser, Secret: loginSecret, Source: "docker login"}, nil
	}
	noLogin := func() (Credentials, error) { return Credentials{}, nil }

	t.Run("flag wins over variables and docker login", func(t *testing.T) {
		// Synthetic: every source set.
		s := credentialSources{getenv: envMap(map[string]string{
			EnvUsername: "hub-user", EnvToken: "hub-value",
			EnvDockerUsername: "tf-user", EnvDockerPassword: "tf-value",
		}), dockerLogin: login}
		got, err := s.resolve("flag-user", "flag-value")
		require.NoError(t, err)
		assert.Equal(t, Credentials{Username: "flag-user", Secret: "flag-value", Source: "flag"}, got)
	})

	t.Run("flag token takes the username from the environment", func(t *testing.T) {
		// Synthetic: --token with DOCKERHUB_USERNAME.
		s := credentialSources{getenv: envMap(map[string]string{EnvUsername: "hub-user"}), dockerLogin: login}
		got, err := s.resolve("", "flag-value")
		require.NoError(t, err)
		assert.Equal(t, "hub-user", got.Username)
		assert.Equal(t, "flag-value", got.Secret)
	})

	t.Run("DOCKERHUB_TOKEN before DOCKER_PASSWORD", func(t *testing.T) {
		// Synthetic: both variable pairs set.
		s := credentialSources{getenv: envMap(map[string]string{
			EnvUsername: "hub-user", EnvToken: "hub-value",
			EnvDockerUsername: "tf-user", EnvDockerPassword: "tf-value",
		}), dockerLogin: login}
		got, err := s.resolve("", "")
		require.NoError(t, err)
		assert.Equal(t, Credentials{Username: "hub-user", Secret: "hub-value", Source: EnvToken}, got)
	})

	t.Run("DOCKER_PASSWORD pairs with DOCKER_USERNAME", func(t *testing.T) {
		// Synthetic: DOCKERHUB_USERNAME left over, the secret comes from DOCKER_PASSWORD.
		s := credentialSources{getenv: envMap(map[string]string{
			EnvUsername:       "hub-user",
			EnvDockerUsername: "tf-user", EnvDockerPassword: "tf-value",
		}), dockerLogin: login}
		got, err := s.resolve("", "")
		require.NoError(t, err)
		assert.Equal(t, Credentials{Username: "tf-user", Secret: "tf-value", Source: EnvDockerPassword}, got)
	})

	t.Run("docker login when no token is set", func(t *testing.T) {
		// Synthetic: empty environment.
		s := credentialSources{getenv: envMap(nil), dockerLogin: login}
		got, err := s.resolve("", "")
		require.NoError(t, err)
		assert.Equal(t, Credentials{Username: loginUser, Secret: loginSecret, Source: "docker login"}, got)
	})

	t.Run("docker login with the same user in another case", func(t *testing.T) {
		// Synthetic: Docker IDs compare case-insensitively.
		s := credentialSources{getenv: envMap(nil), dockerLogin: login}
		got, err := s.resolve("Login-User", "")
		require.NoError(t, err)
		assert.Equal(t, loginSecret, got.Secret)
	})

	t.Run("named user that is not the docker login user is an error", func(t *testing.T) {
		// Synthetic: --user names an organization, the sign-in is a person.
		s := credentialSources{getenv: envMap(nil), dockerLogin: login}
		_, err := s.resolve("some-org", "")
		require.Error(t, err)
		assert.Contains(t, err.Error(), `"some-org"`)

		// Synthetic: the same through DOCKERHUB_USERNAME.
		s = credentialSources{getenv: envMap(map[string]string{EnvUsername: "other-user"}), dockerLogin: login}
		_, err = s.resolve("", "")
		require.Error(t, err)
	})

	t.Run("docker login error is returned", func(t *testing.T) {
		// Synthetic: a broken credential helper.
		s := credentialSources{getenv: envMap(nil), dockerLogin: func() (Credentials, error) {
			return Credentials{}, errors.New("helper failed")
		}}
		_, err := s.resolve("", "")
		require.EqualError(t, err, "helper failed")
	})

	t.Run("nothing anywhere", func(t *testing.T) {
		// Synthetic: no variables, no sign-in; the username alone is kept.
		s := credentialSources{getenv: envMap(map[string]string{EnvDockerUsername: "tf-user"}), dockerLogin: noLogin}
		got, err := s.resolve("", "")
		require.NoError(t, err)
		assert.Equal(t, Credentials{Username: "tf-user"}, got)
	})

	t.Run("environment only never reads docker login", func(t *testing.T) {
		// Synthetic: the connection path has no dockerLogin.
		s := credentialSources{getenv: envMap(nil)}
		got, err := s.resolve("", "")
		require.NoError(t, err)
		assert.Empty(t, got.Secret)
	})
}

func writeDockerConfig(t *testing.T, body string) string {
	t.Helper()
	dir := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(dir, "config.json"), []byte(body), 0o600))
	return dir
}

func noDefaultStore(string) string { return "" }

func TestReadDockerLogin(t *testing.T) {
	// docker reads DOCKER_AUTH_CONFIG on top of config.json.
	t.Setenv("DOCKER_AUTH_CONFIG", "")
	auth := func(user, secret string) string {
		return base64.StdEncoding.EncodeToString([]byte(user + ":" + secret))
	}

	t.Run("auths entry for Docker Hub", func(t *testing.T) {
		// Synthetic: the config.json shape `docker login` writes without a helper.
		dir := writeDockerConfig(t, `{"auths":{"https://index.docker.io/v1/":{"auth":"`+auth("hub-user", "hub-value")+`"}}}`)
		got, err := readDockerLogin(dir, noDefaultStore)
		require.NoError(t, err)
		assert.Equal(t, Credentials{Username: "hub-user", Secret: "hub-value", Source: "docker login"}, got)
	})

	t.Run("another registry's login is never used", func(t *testing.T) {
		// Synthetic: only a private registry is logged in.
		dir := writeDockerConfig(t, `{"auths":{"registry.example.com":{"auth":"`+auth("reg-user", "reg-value")+`"}}}`)
		got, err := readDockerLogin(dir, noDefaultStore)
		require.NoError(t, err)
		assert.Empty(t, got.Secret)
		assert.Empty(t, got.Username)
	})

	t.Run("identity token only", func(t *testing.T) {
		// Synthetic: an entry with an identity token and no password.
		identityValue := "identity-value"
		body, err := json.Marshal(map[string]any{"auths": map[string]any{
			dockerHubAuthKey: map[string]string{"identitytoken": identityValue},
		}})
		require.NoError(t, err)
		dir := writeDockerConfig(t, string(body))
		_, err = readDockerLogin(dir, noDefaultStore)
		require.Error(t, err)
		assert.Contains(t, err.Error(), "identity token")
	})

	t.Run("no config file", func(t *testing.T) {
		// Synthetic: docker was never used.
		detected := false
		got, err := readDockerLogin(t.TempDir(), func(s string) string { detected = true; return "" })
		require.NoError(t, err)
		assert.Empty(t, got.Secret)
		assert.True(t, detected, "without credentials in the file, the platform's default helper is looked up as docker does")
	})

	t.Run("malformed config file", func(t *testing.T) {
		// Synthetic.
		dir := writeDockerConfig(t, `{"auths":`)
		_, err := readDockerLogin(dir, noDefaultStore)
		require.Error(t, err)
	})

	t.Run("credential helper", func(t *testing.T) {
		if runtime.GOOS == "windows" {
			t.Skip("the fake helper is a shell script")
		}
		// Synthetic: a helper that knows only Docker Hub, answering the
		// docker-credential-helpers protocol (key on stdin, JSON on stdout).
		bin := t.TempDir()
		script := `#!/bin/sh
read key
if [ "$key" = "https://index.docker.io/v1/" ]; then
  echo '{"ServerURL":"https://index.docker.io/v1/","Username":"helper-user","Secret":"helper-value"}'
  exit 0
fi
echo "credentials not found in native keychain"
exit 1
`
		require.NoError(t, os.WriteFile(filepath.Join(bin, "docker-credential-mqltest"), []byte(script), 0o700))
		t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))

		dir := writeDockerConfig(t, `{"auths":{"https://index.docker.io/v1/":{}},"credsStore":"mqltest"}`)
		got, err := readDockerLogin(dir, noDefaultStore)
		require.NoError(t, err)
		assert.Equal(t, Credentials{Username: "helper-user", Secret: "helper-value", Source: "docker login"}, got)

		// credHelpers for another registry does not change the Docker Hub lookup.
		dir = writeDockerConfig(t, `{"credsStore":"mqltest","credHelpers":{"registry.example.com":"missing"}}`)
		got, err = readDockerLogin(dir, noDefaultStore)
		require.NoError(t, err)
		assert.Equal(t, "helper-value", got.Secret)
	})

	t.Run("missing credential helper", func(t *testing.T) {
		// Synthetic: credsStore names a helper that is not installed.
		dir := writeDockerConfig(t, `{"credsStore":"mqltest-not-installed"}`)
		_, err := readDockerLogin(dir, noDefaultStore)
		require.Error(t, err)
	})
}
