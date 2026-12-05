// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package connection

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/inventory"
	"go.mondoo.com/mql/providers-sdk/v1/vault"
)

// loginToken is the token in testdata/login-approle.json.
const loginToken = "hvs.fixture-login-token"

// loginServer answers a login at auth/<mount>/login with the given fixture
// and status, records the body, and counts revocations of the login token.
// Every GET goes to the fixture server, which sees the login token as the
// token it accepts.
type loginServer struct {
	*httptest.Server
	body    map[string]string
	path    string
	revoked atomic.Int32
}

func newLoginServer(t *testing.T, fixture string, status int) *loginServer {
	t.Helper()
	fixtures := newFixtureServer(t)
	ls := &loginServer{}
	ls.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/v1/auth/token/revoke-self":
			assert.Equal(t, loginToken, r.Header.Get("X-Vault-Token"))
			ls.revoked.Add(1)
			w.WriteHeader(http.StatusNoContent)
		case r.Method == http.MethodPost:
			assert.Empty(t, r.Header.Get("X-Vault-Token"), "a login sends no token")
			assert.Equal(t, "application/json", r.Header.Get("Content-Type"))
			ls.path = r.URL.Path
			require.NoError(t, json.NewDecoder(r.Body).Decode(&ls.body))
			w.WriteHeader(status)
			_, _ = w.Write(readFixture(t, fixture))
		default:
			if r.Header.Get("X-Vault-Token") == loginToken {
				r.Header.Set("X-Vault-Token", fixtureToken)
			}
			fixtures.Config.Handler.ServeHTTP(w, r)
		}
	}))
	t.Cleanup(ls.Close)
	return ls
}

func loginConfig(address string, options map[string]string, creds ...*vault.Credential) *inventory.Config {
	opts := map[string]string{OptionAddress: address}
	for k, v := range options {
		opts[k] = v
	}
	return &inventory.Config{Options: opts, Credentials: creds}
}

// Measured: the answer of an AppRole login on Vault 2.2.2, 2026-12-01.
func TestLoginAppRole(t *testing.T) {
	clearVaultEnv(t)
	t.Setenv(EnvToken, "s.from-the-environment")
	srv := newLoginServer(t, "login-approle.json", http.StatusOK)

	conn, err := NewVaultConnection(1, &inventory.Asset{}, loginConfig(srv.URL,
		map[string]string{OptionAuthMethod: "approle"},
		vault.NewPasswordCredential("role-1", "secret-1\n")))
	require.NoError(t, err)
	assert.Equal(t, "/v1/auth/approle/login", srv.path)
	assert.Equal(t, map[string]string{"role_id": "role-1", "secret_id": "secret-1"}, srv.body)
	assert.Equal(t, loginToken, conn.Client().token, "the login token replaces VAULT_TOKEN")

	_, err = conn.SecretsEngines()
	require.NoError(t, err, "later reads use the login token")

	conn.Close()
	conn.Close()
	assert.Equal(t, int32(1), srv.revoked.Load(), "the login token is revoked once")
}

// Measured: the login answer of Vault 2.2.2; the mount and body are what the
// provider sends to a kubernetes method at a custom path.
func TestLoginKubernetesCustomMount(t *testing.T) {
	clearVaultEnv(t)
	srv := newLoginServer(t, "login-approle.json", http.StatusOK)
	jwtFile := filepath.Join(t.TempDir(), "token")
	require.NoError(t, os.WriteFile(jwtFile, []byte("eyJ.sa.token\n"), 0o600))

	conn, err := NewVaultConnection(1, &inventory.Asset{}, loginConfig(srv.URL, map[string]string{
		OptionAuthMethod: "kubernetes",
		OptionAuthMount:  "/k8s/prod/",
		OptionRole:       "mql",
		OptionJWTFile:    jwtFile,
	}))
	require.NoError(t, err)
	assert.Equal(t, "/v1/auth/k8s/prod/login", srv.path)
	assert.Equal(t, map[string]string{"role": "mql", "jwt": "eyJ.sa.token"}, srv.body)
	conn.Close()
	assert.Equal(t, int32(1), srv.revoked.Load())
}

// Measured: refusals of Vault 2.2.2 (Vault 1.15.6 and OpenBao 2.7.3 sent the
// same), 2026-12-01.
func TestLoginRefused(t *testing.T) {
	for fixture, status := range map[string]int{
		"login-approle-badsecret.json": http.StatusBadRequest,
		"login-approle-nosecret.json":  http.StatusBadRequest,
		"login-k8s-wrongsa.json":       http.StatusForbidden,
		"login-jwt-wrongclaim.json":    http.StatusBadRequest,
		"login-nomount.json":           http.StatusForbidden,
	} {
		t.Run(fixture, func(t *testing.T) {
			clearVaultEnv(t)
			srv := newLoginServer(t, fixture, status)
			_, err := NewVaultConnection(1, &inventory.Asset{}, loginConfig(srv.URL,
				map[string]string{OptionAuthMethod: "approle"},
				vault.NewPasswordCredential("role-1", "")))
			require.Error(t, err)
			assert.Equal(t, llx.ErrorKind_ERROR_KIND_UNAUTHENTICATED, llx.KindOf(err))
			assert.ErrorContains(t, err, "failed to log in to Vault with the approle auth method at auth/approle/login")
			assert.ErrorContains(t, err, "Vault POST auth/approle/login")
			assert.Zero(t, srv.revoked.Load(), "nothing to revoke")
		})
	}
}

// Synthetic: a server that answers the login without a token.
func TestLoginWithoutToken(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"auth":null}`))
	}))
	defer srv.Close()
	client, err := NewClient(ClientOptions{Address: srv.URL})
	require.NoError(t, err)
	err = client.Login(context.Background(), &Login{Method: AuthMethodJWT, JWT: "j"})
	assert.Equal(t, llx.ErrorKind_ERROR_KIND_MALFORMED_DATA, llx.KindOf(err))
}

// Synthetic: a sealed server cannot log anyone in, and is still an asset.
func TestLoginSkippedWhenSealed(t *testing.T) {
	clearVaultEnv(t)
	var posts atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost {
			posts.Add(1)
		}
		_, _ = w.Write(readFixture(t, "sealed-sys-health.json"))
	}))
	defer srv.Close()

	conn, err := NewVaultConnection(1, &inventory.Asset{}, loginConfig(srv.URL,
		map[string]string{OptionAuthMethod: "approle"},
		vault.NewPasswordCredential("role-1", "secret-1")))
	require.NoError(t, err)
	assert.True(t, conn.Health().Sealed)
	conn.Close()
	assert.Zero(t, posts.Load(), "no login and no revocation")
}

// Synthetic: how options and credentials become a login.
func TestClientOptionsLogin(t *testing.T) {
	jwtFile := filepath.Join(t.TempDir(), "jwt")
	require.NoError(t, os.WriteFile(jwtFile, []byte(" eyJ.file \n"), 0o600))
	emptyFile := filepath.Join(t.TempDir(), "empty")
	require.NoError(t, os.WriteFile(emptyFile, []byte("\n"), 0o600))

	t.Run("approle without a secret ID", func(t *testing.T) {
		clearVaultEnv(t)
		opts, err := clientOptions(loginConfig("v", map[string]string{OptionAuthMethod: "AppRole"},
			vault.NewPasswordCredential(" role-1 ", "")))
		require.NoError(t, err)
		require.NotNil(t, opts.Login)
		assert.Equal(t, map[string]string{"role_id": "role-1"}, opts.Login.payload(), "a role without bind_secret_id")
		assert.Equal(t, "auth/approle/login", opts.Login.path())
		assert.Empty(t, opts.Token)
	})

	t.Run("approle without a role ID", func(t *testing.T) {
		clearVaultEnv(t)
		_, err := clientOptions(loginConfig("v", map[string]string{OptionAuthMethod: "approle"}))
		assert.ErrorContains(t, err, "--role-id")
	})

	t.Run("jwt from a file, without a role", func(t *testing.T) {
		clearVaultEnv(t)
		opts, err := clientOptions(loginConfig("v", map[string]string{OptionAuthMethod: "jwt", OptionJWTFile: jwtFile}))
		require.NoError(t, err)
		assert.Equal(t, map[string]string{"jwt": "eyJ.file"}, opts.Login.payload(), "the method's default_role applies")
	})

	t.Run("a JWT credential wins over the file", func(t *testing.T) {
		clearVaultEnv(t)
		opts, err := clientOptions(loginConfig("v",
			map[string]string{OptionAuthMethod: "jwt", OptionRole: "ci", OptionJWTFile: jwtFile},
			vault.NewPasswordCredential("", "eyJ.cred")))
		require.NoError(t, err)
		assert.Equal(t, map[string]string{"jwt": "eyJ.cred", "role": "ci"}, opts.Login.payload())
	})

	t.Run("jwt without a JWT", func(t *testing.T) {
		clearVaultEnv(t)
		_, err := clientOptions(loginConfig("v", map[string]string{OptionAuthMethod: "jwt"}))
		assert.ErrorContains(t, err, "--jwt-file")
	})

	t.Run("an empty JWT file", func(t *testing.T) {
		clearVaultEnv(t)
		_, err := clientOptions(loginConfig("v", map[string]string{OptionAuthMethod: "jwt", OptionJWTFile: emptyFile}))
		assert.ErrorContains(t, err, "is empty")
	})

	t.Run("kubernetes reads the service account token by default", func(t *testing.T) {
		clearVaultEnv(t)
		defer func(old string) { DefaultKubernetesJWTFile = old }(DefaultKubernetesJWTFile)
		DefaultKubernetesJWTFile = jwtFile
		opts, err := clientOptions(loginConfig("v", map[string]string{OptionAuthMethod: "kubernetes", OptionRole: "mql"}))
		require.NoError(t, err)
		assert.Equal(t, map[string]string{"jwt": "eyJ.file", "role": "mql"}, opts.Login.payload())

		DefaultKubernetesJWTFile = filepath.Join(t.TempDir(), "missing")
		_, err = clientOptions(loginConfig("v", map[string]string{OptionAuthMethod: "kubernetes", OptionRole: "mql"}))
		assert.ErrorContains(t, err, "cannot read the JWT", "outside a pod the default file is missing")
	})

	t.Run("kubernetes without a role", func(t *testing.T) {
		clearVaultEnv(t)
		_, err := clientOptions(loginConfig("v", map[string]string{OptionAuthMethod: "kubernetes", OptionJWTFile: jwtFile}))
		assert.ErrorContains(t, err, "--role")
	})

	t.Run("unknown method", func(t *testing.T) {
		clearVaultEnv(t)
		_, err := clientOptions(loginConfig("v", map[string]string{OptionAuthMethod: "ldap"}))
		assert.ErrorContains(t, err, `unsupported auth method "ldap"`)
	})

	t.Run("token method keeps the token", func(t *testing.T) {
		clearVaultEnv(t)
		opts, err := clientOptions(loginConfig("v", map[string]string{OptionAuthMethod: "token"},
			vault.NewPasswordCredential("", "s.tok")))
		require.NoError(t, err)
		assert.Nil(t, opts.Login)
		assert.Equal(t, "s.tok", opts.Token)
	})
}
