// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package connection

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/providers-sdk/v1/inventory"
	"go.mondoo.com/mql/providers-sdk/v1/vault"
)

func clearNomadEnv(t *testing.T) {
	for _, k := range []string{EnvAddress, EnvToken, EnvRegion, EnvNamespace, EnvCACert,
		EnvClientCert, EnvClientKey, EnvTLSServer, EnvSkipVerify} {
		t.Setenv(k, "")
	}
}

func TestNormalizeAddress(t *testing.T) {
	cases := map[string]string{
		"nomad.example.com":                "http://nomad.example.com:4646",
		"10.0.0.11:4646":                   "http://10.0.0.11:4646",
		"https://nomad.example.com":        "https://nomad.example.com:4646",
		"https://nomad.example.com:8443/":  "https://nomad.example.com:8443",
		" http://127.0.0.1:4646 ":          "http://127.0.0.1:4646",
		"https://[2001:db8::1]:4646":       "https://[2001:db8::1]:4646",
		"https://nomad.example.com/prefix": "https://nomad.example.com:4646/prefix",
	}
	for in, want := range cases {
		got, err := normalizeAddress(in)
		require.NoError(t, err, in)
		assert.Equal(t, want, got, in)
	}
	for _, bad := range []string{"", "ftp://nomad.example.com", "http://"} {
		_, err := normalizeAddress(bad)
		assert.Error(t, err, bad)
	}
}

func TestClientConfigPrecedence(t *testing.T) {
	clearNomadEnv(t)
	t.Setenv(EnvAddress, "https://env.example.com:4646")
	t.Setenv(EnvToken, "env-token")
	t.Setenv(EnvRegion, "env-region")
	t.Setenv(EnvNamespace, "env-ns")
	t.Setenv(EnvCACert, "/env/ca.pem")

	// Environment only.
	cfg, err := clientConfig(&inventory.Config{Options: map[string]string{}})
	require.NoError(t, err)
	assert.Equal(t, "https://env.example.com:4646", cfg.Address)
	assert.Equal(t, "env-token", cfg.SecretID)
	assert.Equal(t, "env-region", cfg.Region)
	assert.Equal(t, "env-ns", cfg.Namespace)
	assert.Equal(t, "/env/ca.pem", cfg.TLSConfig.CACert)

	// Flags and credentials win.
	cfg, err = clientConfig(&inventory.Config{
		Options: map[string]string{
			OptionAddress:   "flag.example.com",
			OptionRegion:    "eu",
			OptionNamespace: "team-a",
			OptionCACert:    "/flag/ca.pem",
		},
		Credentials: []*vault.Credential{vault.NewPasswordCredential("", "flag-token\n")},
	})
	require.NoError(t, err)
	assert.Equal(t, "http://flag.example.com:4646", cfg.Address)
	assert.Equal(t, "flag-token", cfg.SecretID, "a trailing newline is trimmed")
	assert.Equal(t, "eu", cfg.Region)
	assert.Equal(t, "team-a", cfg.Namespace)
	assert.Equal(t, "/flag/ca.pem", cfg.TLSConfig.CACert)
	assert.False(t, cfg.TLSConfig.Insecure)
}

func TestClientConfigTLS(t *testing.T) {
	clearNomadEnv(t)
	base := map[string]string{OptionAddress: "https://nomad.example.com"}

	t.Setenv(EnvSkipVerify, "true")
	cfg, err := clientConfig(&inventory.Config{Options: base})
	require.NoError(t, err)
	assert.True(t, cfg.TLSConfig.Insecure)

	t.Setenv(EnvSkipVerify, "maybe")
	_, err = clientConfig(&inventory.Config{Options: base})
	assert.Error(t, err, "an unreadable NOMAD_SKIP_VERIFY is an error, not silently ignored")

	t.Setenv(EnvSkipVerify, "")
	_, err = clientConfig(&inventory.Config{Options: map[string]string{
		OptionAddress: "https://nomad.example.com", OptionClientCert: "/cli.pem",
	}})
	assert.Error(t, err, "a client certificate needs its key")

	cfg, err = clientConfig(&inventory.Config{Insecure: true, Options: base})
	require.NoError(t, err)
	assert.True(t, cfg.TLSConfig.Insecure, "the global --insecure applies")
}

func TestClientConfigNoAddress(t *testing.T) {
	clearNomadEnv(t)
	_, err := clientConfig(&inventory.Config{Options: map[string]string{}})
	assert.ErrorContains(t, err, EnvAddress)
}

// fakeAgent answers /v1/regions and /v1/acl/token/self like a Nomad agent.
// Synthetic: from https://developer.hashicorp.com/nomad/api-docs/regions and
// https://developer.hashicorp.com/nomad/api-docs/acl/tokens#read-self-token.
func fakeAgent(t *testing.T, selfStatus int, selfBody string) (*httptest.Server, *[]string) {
	var tokens []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/regions":
			_, _ = w.Write([]byte(`["global"]`))
		case "/v1/acl/token/self":
			tokens = append(tokens, r.Header.Get("X-Nomad-Token"))
			w.WriteHeader(selfStatus)
			_, _ = w.Write([]byte(selfBody))
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(srv.Close)
	return srv, &tokens
}

func connectTo(addr, token string) (*NomadConnection, error) {
	conf := &inventory.Config{Options: map[string]string{OptionAddress: addr}}
	if token != "" {
		conf.Credentials = []*vault.Credential{vault.NewPasswordCredential("", token)}
	}
	return NewNomadConnection(1, &inventory.Asset{}, conf)
}

func TestNewNomadConnection(t *testing.T) {
	clearNomadEnv(t)

	t.Run("valid token", func(t *testing.T) {
		srv, tokens := fakeAgent(t, 200, `{"AccessorID":"b780e702-98ce-521f-2e5f-c6b87de05b24","SecretID":"test-token","Type":"management"}`)
		conn, err := connectTo(srv.URL, "test-token")
		require.NoError(t, err)
		assert.Equal(t, []string{"test-token"}, *tokens)
		assert.Equal(t, srv.URL, conn.Address())
		assert.Equal(t, srv.Listener.Addr().String(), conn.Host())
		assert.Equal(t, []string{"//platformid.api.mondoo.app/runtime/nomad/address/" + conn.Host()}, conn.PlatformIDs())
	})

	t.Run("unknown token", func(t *testing.T) {
		srv, _ := fakeAgent(t, 403, "ACL token not found")
		_, err := connectTo(srv.URL, "wrong")
		assert.ErrorContains(t, err, "check the token")
	})

	t.Run("acl disabled", func(t *testing.T) {
		srv, _ := fakeAgent(t, 400, "ACL support disabled")
		_, err := connectTo(srv.URL, "any")
		assert.NoError(t, err, "a cluster without ACLs accepts any token")
	})

	t.Run("no token", func(t *testing.T) {
		srv, tokens := fakeAgent(t, 403, "ACL token not found")
		_, err := connectTo(srv.URL, "")
		assert.NoError(t, err)
		assert.Empty(t, *tokens, "without a token the token is not checked")
	})

	t.Run("not a nomad agent", func(t *testing.T) {
		srv := httptest.NewServer(http.NotFoundHandler())
		t.Cleanup(srv.Close)
		_, err := connectTo(srv.URL, "")
		assert.ErrorContains(t, err, "failed to connect to Nomad")
	})
}

func TestNomadPlatformIDs(t *testing.T) {
	assert.Equal(t, []string{"//platformid.api.mondoo.app/runtime/nomad/address/nomad.example.com:4646/region/eu"},
		NomadPlatformIDs("nomad.example.com:4646", "eu"))
	p := NewNomadPlatform("nomad.example.com:4646", "1.11.0")
	assert.Equal(t, "nomad", p.Name)
	assert.Equal(t, []string{"nomad"}, p.Family)
	assert.Equal(t, "api", p.Kind)
	assert.Equal(t, "1.11.0", p.Version)
}
