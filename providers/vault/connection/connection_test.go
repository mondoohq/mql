// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package connection

import (
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/inventory"
	"go.mondoo.com/mql/providers-sdk/v1/vault"
)

func clearVaultEnv(t *testing.T) {
	t.Helper()
	for _, name := range []string{EnvAddress, EnvToken, EnvNamespace, EnvCACert, EnvSkipVerify} {
		t.Setenv(name, "")
	}
}

// Synthetic: precedence of flags, inventory credentials and environment.
func TestClientOptions(t *testing.T) {
	t.Run("environment only", func(t *testing.T) {
		clearVaultEnv(t)
		t.Setenv(EnvAddress, "https://env.example.com:8200")
		t.Setenv(EnvToken, " s.env \n")
		t.Setenv(EnvNamespace, "team-env")
		opts, err := clientOptions(&inventory.Config{Options: map[string]string{}})
		require.NoError(t, err)
		assert.Equal(t, "https://env.example.com:8200", opts.Address)
		assert.Equal(t, "s.env", opts.Token)
		assert.Equal(t, "team-env", opts.Namespace)
		assert.False(t, opts.Insecure)
	})

	t.Run("options and credential win over the environment", func(t *testing.T) {
		clearVaultEnv(t)
		t.Setenv(EnvAddress, "https://env.example.com:8200")
		t.Setenv(EnvToken, "s.env")
		opts, err := clientOptions(&inventory.Config{
			Options: map[string]string{
				OptionAddress:   "https://flag.example.com",
				OptionNamespace: "team-flag",
				OptionCACert:    "/etc/ca.pem",
				OptionInsecure:  "true",
			},
			Credentials: []*vault.Credential{
				vault.NewPasswordCredential("", "s.first\n"),
				vault.NewPasswordCredential("", "s.second"),
			},
		})
		require.NoError(t, err)
		assert.Equal(t, "https://flag.example.com", opts.Address)
		assert.Equal(t, "s.first", opts.Token, "the first password credential wins and loses its newline")
		assert.Equal(t, "team-flag", opts.Namespace)
		assert.Equal(t, "/etc/ca.pem", opts.CACert)
		assert.True(t, opts.Insecure)
	})

	t.Run("global insecure flag", func(t *testing.T) {
		clearVaultEnv(t)
		opts, err := clientOptions(&inventory.Config{
			Insecure:    true,
			Options:     map[string]string{OptionAddress: "vault.example.com"},
			Credentials: []*vault.Credential{vault.NewPasswordCredential("", "t")},
		})
		require.NoError(t, err)
		assert.True(t, opts.Insecure)
	})

	t.Run("VAULT_SKIP_VERIFY", func(t *testing.T) {
		conf := func() *inventory.Config {
			return &inventory.Config{
				Options:     map[string]string{OptionAddress: "vault.example.com"},
				Credentials: []*vault.Credential{vault.NewPasswordCredential("", "t")},
			}
		}
		for value, want := range map[string]bool{"true": true, "1": true, "false": false, "0": false} {
			clearVaultEnv(t)
			t.Setenv(EnvSkipVerify, value)
			opts, err := clientOptions(conf())
			require.NoError(t, err, value)
			assert.Equal(t, want, opts.Insecure, value)
		}

		clearVaultEnv(t)
		t.Setenv(EnvSkipVerify, "yes please")
		_, err := clientOptions(conf())
		assert.ErrorContains(t, err, EnvSkipVerify)

		// The flag wins over the environment, so an unreadable value does
		// not fail a connection that asked for --insecure.
		clearVaultEnv(t)
		t.Setenv(EnvSkipVerify, "yes please")
		c := conf()
		c.Options[OptionInsecure] = "true"
		opts, err := clientOptions(c)
		require.NoError(t, err)
		assert.True(t, opts.Insecure)
	})

	t.Run("missing address", func(t *testing.T) {
		clearVaultEnv(t)
		t.Setenv(EnvToken, "t")
		_, err := clientOptions(&inventory.Config{Options: map[string]string{}})
		assert.ErrorContains(t, err, "address is required")
	})

	t.Run("missing token", func(t *testing.T) {
		clearVaultEnv(t)
		_, err := clientOptions(&inventory.Config{Options: map[string]string{OptionAddress: "vault.example.com"}})
		assert.ErrorContains(t, err, "token is required")
	})
}

func fixtureConfig(address, token string) *inventory.Config {
	return &inventory.Config{
		Options:     map[string]string{OptionAddress: address},
		Credentials: []*vault.Credential{vault.NewPasswordCredential("", token)},
	}
}

// Measured: the answers come from the Vault 2.0.0 fixtures (testdata/README.md).
func TestNewVaultConnection(t *testing.T) {
	clearVaultEnv(t)
	srv := newFixtureServer(t)

	conn, err := NewVaultConnection(1, &inventory.Asset{}, fixtureConfig(srv.URL, fixtureToken))
	require.NoError(t, err)
	assert.Equal(t, "2.0.0", conn.Health().Version)
	assert.Equal(t, conn.Health().ClusterID, conn.ClusterKey())
	assert.NotEmpty(t, conn.ClusterKey())

	t.Run("a token the server does not accept fails the connection", func(t *testing.T) {
		_, err := NewVaultConnection(2, &inventory.Asset{}, fixtureConfig(srv.URL, "wrong"))
		require.Error(t, err)
		assert.ErrorContains(t, err, "check the token")
		assert.Equal(t, llx.ErrorKind_ERROR_KIND_UNAUTHENTICATED, llx.KindOf(err))
	})
}

// Measured: one sys/mounts request for any number of readers.
func TestSecretsEnginesFetchedOnce(t *testing.T) {
	clearVaultEnv(t)
	var mountReads atomic.Int32
	fixtures := newFixtureServer(t)
	counting := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1/sys/mounts" {
			mountReads.Add(1)
		}
		fixtures.Config.Handler.ServeHTTP(w, r)
	}))
	defer counting.Close()

	conn, err := NewVaultConnection(1, &inventory.Asset{}, fixtureConfig(counting.URL, fixtureToken))
	require.NoError(t, err)
	for range 3 {
		mounts, err := conn.SecretsEngines()
		require.NoError(t, err)
		assert.Len(t, mounts, 8)
	}
	assert.Equal(t, int32(1), mountReads.Load())
}

func TestNewVaultConnectionWithoutUsableServer(t *testing.T) {
	clearVaultEnv(t)

	t.Run("sealed server is still an asset", func(t *testing.T) {
		// Measured: Vault 2.0.0 after `vault operator seal`. sys/health
		// answers 200 to the query the provider sends and carries no
		// cluster id, every authenticated path answers 503.
		var authenticated atomic.Int32
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/v1/sys/health" {
				assert.Equal(t, "200", r.URL.Query().Get("sealedcode"), "without it a sealed server answers 503")
				_, _ = w.Write(readFixture(t, "sealed-sys-health.json"))
				return
			}
			authenticated.Add(1)
			w.WriteHeader(http.StatusServiceUnavailable)
			_, _ = w.Write(readFixture(t, "sealed-sys-mounts.json"))
		}))
		defer srv.Close()

		conn, err := NewVaultConnection(1, &inventory.Asset{}, fixtureConfig(srv.URL, "t"))
		require.NoError(t, err)
		assert.True(t, conn.Health().Sealed)
		assert.True(t, conn.Health().Initialized)
		assert.Equal(t, "2.0.0", conn.Health().Version)
		assert.Zero(t, authenticated.Load(), "a sealed server cannot check a token")
		assert.Empty(t, conn.Health().ClusterID)
		assert.Equal(t, srv.Listener.Addr().String(), conn.ClusterKey(), "without a cluster id the address identifies the server")

		_, err = conn.SecretsEngines()
		assert.Equal(t, llx.ErrorKind_ERROR_KIND_UNAVAILABLE, llx.KindOf(err))
	})

	// Synthetic: an address that answers HTTP but is no Vault server.
	t.Run("address is not a Vault server", func(t *testing.T) {
		srv := httptest.NewServer(http.NotFoundHandler())
		defer srv.Close()
		_, err := NewVaultConnection(1, &inventory.Asset{}, fixtureConfig(srv.URL, "t"))
		assert.ErrorContains(t, err, "failed to connect to Vault")
	})
}
