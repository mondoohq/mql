// Copyright Mondoo, Inc. 2024, 2027
// SPDX-License-Identifier: BUSL-1.1

package connection

import (
	"context"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/llx"
)

// Synthetic: address forms a user may type; no target involved.
func TestParseAddress(t *testing.T) {
	for _, tc := range []struct {
		in   string
		want string
	}{
		{"https://vault.example.com:8200", "https://vault.example.com:8200"},
		{"vault.example.com:8200", "https://vault.example.com:8200"},
		{"  http://127.0.0.1:8200/ ", "http://127.0.0.1:8200"},
		{"https://vault.example.com/v1", "https://vault.example.com"},
		{"https://vault.example.com/v1/", "https://vault.example.com"},
		{"https://proxy.example.com/vault/", "https://proxy.example.com/vault"},
		{"https://proxy.example.com/vault/v1", "https://proxy.example.com/vault"},
		{"https://user:pw@vault.example.com?x=1#f", "https://vault.example.com"},
	} {
		u, err := ParseAddress(tc.in)
		require.NoError(t, err, tc.in)
		assert.Equal(t, tc.want, u.String(), tc.in)
	}

	for _, in := range []string{"", "   ", "ftp://vault.example.com", "https://", "https://vault example.com"} {
		_, err := ParseAddress(in)
		assert.Error(t, err, "%q", in)
	}
}

func TestSecondsUnmarshal(t *testing.T) {
	for _, tc := range []struct {
		name string
		in   string
		want Seconds
	}{
		// Measured: Vault 2.0.0, pki/roles/<name> "max_ttl" and sys/mounts "max_lease_ttl".
		{"number of seconds", `31536000`, 31536000},
		// Measured: Vault 2.0.0, pki/config/crl "expiry" and "delta_rebuild_interval".
		{"hours", `"72h"`, 259200},
		{"minutes", `"15m"`, 900},
		// Measured: Vault 2.0.0, pki/config/auto-tidy "pause_duration".
		{"zero duration", `"0s"`, 0},
		// Synthetic: forms other versions and endpoints use; no target showed these.
		{"digits in a string", `"3600"`, 3600},
		{"mixed duration", `"1h30m"`, 5400},
		{"empty string", `""`, 0},
		{"null", `null`, 0},
		{"float", `86400.0`, 86400},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var got struct {
				V Seconds `json:"v"`
			}
			require.NoError(t, json.Unmarshal([]byte(`{"v":`+tc.in+`}`), &got))
			assert.Equal(t, tc.want, got.V)
		})
	}

	// Synthetic: values that are not durations must not read as zero.
	for _, in := range []string{`"soon"`, `true`, `[1]`} {
		var got struct {
			V Seconds `json:"v"`
		}
		assert.Error(t, json.Unmarshal([]byte(`{"v":`+in+`}`), &got), in)
	}
}

// Synthetic: a local server records what the client sends.
func TestClientRequest(t *testing.T) {
	var got *http.Request
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got = r.Clone(context.Background())
		_, _ = w.Write([]byte(`{"data":{"keys":["a"]}}`))
	}))
	defer srv.Close()

	client, err := NewClient(ClientOptions{Address: srv.URL + "/vault/", Token: " s.token\n", Namespace: "/team-a/"})
	require.NoError(t, err)
	keys, err := client.List(context.Background(), "pki/certs")
	require.NoError(t, err)
	assert.Equal(t, []string{"a"}, keys)

	require.NotNil(t, got)
	assert.Equal(t, http.MethodGet, got.Method)
	assert.Equal(t, "/vault/v1/pki/certs", got.URL.Path, "a path prefix of the address is kept")
	assert.Equal(t, "true", got.URL.Query().Get("list"))
	assert.Equal(t, "s.token", got.Header.Get("X-Vault-Token"), "whitespace around a token read from a file is dropped")
	assert.Equal(t, "team-a", got.Header.Get("X-Vault-Namespace"))
	assert.Equal(t, "team-a", client.Namespace())
}

// Synthetic: without a namespace the header must be absent, an empty one
// makes Vault Enterprise look up a namespace named "".
func TestClientOmitsEmptyNamespace(t *testing.T) {
	var headers http.Header
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		headers = r.Header.Clone()
		_, _ = w.Write([]byte(`{"data":{}}`))
	}))
	defer srv.Close()

	client, err := NewClient(ClientOptions{Address: srv.URL, Token: "t"})
	require.NoError(t, err)
	var out map[string]any
	require.NoError(t, client.Read(context.Background(), "sys/mounts", &out))
	_, present := headers["X-Vault-Namespace"]
	assert.False(t, present)
}

func TestListEmpty(t *testing.T) {
	// Measured: Vault 2.0.0 answers a list without entries with 404 and
	// this body (pki_empty/certs?list=true).
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNotFound)
		_, _ = w.Write(readFixture(t, "pki_empty-certs.json"))
	}))
	defer srv.Close()

	client, err := NewClient(ClientOptions{Address: srv.URL, Token: "t"})
	require.NoError(t, err)
	keys, err := client.List(context.Background(), "pki_empty/certs")
	require.NoError(t, err)
	assert.Empty(t, keys)

	// The same answer to a read is a missing record, not an empty one.
	var out map[string]any
	err = client.Read(context.Background(), "pki_empty/cert/00", &out)
	require.Error(t, err)
	assert.True(t, IsNotFound(err))
}

func TestResponseErrors(t *testing.T) {
	respond := func(status int, body string, header map[string]string) *Client {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			for k, v := range header {
				w.Header().Set(k, v)
			}
			w.WriteHeader(status)
			_, _ = w.Write([]byte(body))
		}))
		t.Cleanup(srv.Close)
		client, err := NewClient(ClientOptions{Address: srv.URL, Token: "t"})
		require.NoError(t, err)
		return client
	}
	read := func(c *Client) error {
		var out map[string]any
		return c.Read(context.Background(), "sys/audit", &out)
	}

	t.Run("policy does not cover the path", func(t *testing.T) {
		// Measured: Vault 2.0.0, GET sys/raw with a token whose policy lacks the path.
		err := read(respond(http.StatusForbidden, string(readFixture(t, "forbidden.json")), nil))
		require.Error(t, err)
		assert.Equal(t, llx.ErrorKind_ERROR_KIND_FORBIDDEN, llx.KindOf(err))
		assert.True(t, IsForbidden(err))
		assert.Contains(t, err.Error(), "sys/audit")
		assert.Contains(t, err.Error(), "permission denied")
		assert.NotContains(t, err.Error(), "\n", "Vault formats its messages over several lines")
		var llxErr *llx.Error
		require.True(t, errors.As(err, &llxErr))
		assert.NotEqual(t, llx.ErrorScope_ERROR_SCOPE_ASSET, llxErr.Scope, "other paths may still be readable")
	})

	t.Run("token not accepted", func(t *testing.T) {
		// Measured: Vault 2.0.0, GET sys/mounts with X-Vault-Token: not-a-token.
		err := read(respond(http.StatusForbidden, string(readFixture(t, "invalid-token.json")), nil))
		require.Error(t, err)
		assert.Equal(t, llx.ErrorKind_ERROR_KIND_UNAUTHENTICATED, llx.KindOf(err))
		var llxErr *llx.Error
		require.True(t, errors.As(err, &llxErr))
		assert.Equal(t, llx.ErrorScope_ERROR_SCOPE_ASSET, llxErr.Scope, "every call with this token fails")
	})

	t.Run("sealed", func(t *testing.T) {
		// Measured: Vault 2.0.0, GET sys/mounts after `vault operator seal`.
		err := read(respond(http.StatusServiceUnavailable, string(readFixture(t, "sealed-sys-mounts.json")), nil))
		assert.Equal(t, llx.ErrorKind_ERROR_KIND_UNAVAILABLE, llx.KindOf(err))
		assert.Contains(t, err.Error(), "Vault is sealed")
	})

	// Synthetic: the remaining cases follow the Vault API documentation; no
	// target was brought into these states.

	t.Run("rate limited", func(t *testing.T) {
		err := read(respond(http.StatusTooManyRequests, `{"errors":["request path \"sys/audit\": rate limit quota exceeded"]}`, map[string]string{"Retry-After": "7"}))
		assert.Equal(t, llx.ErrorKind_ERROR_KIND_TOO_MANY_REQUESTS, llx.KindOf(err))
		var llxErr *llx.Error
		require.True(t, errors.As(err, &llxErr))
		assert.Equal(t, 7*time.Second, llxErr.RetryAfter)
	})

	t.Run("not found is not classified", func(t *testing.T) {
		err := read(respond(http.StatusNotFound, `{"errors":[]}`, nil))
		require.Error(t, err)
		assert.True(t, IsNotFound(err))
		assert.False(t, IsForbidden(err))
		assert.Equal(t, llx.ErrorKind_ERROR_KIND_UNSPECIFIED, llx.KindOf(err))
	})

	t.Run("answer is not JSON", func(t *testing.T) {
		err := read(respond(http.StatusOK, `<html>login</html>`, nil))
		assert.Equal(t, llx.ErrorKind_ERROR_KIND_MALFORMED_DATA, llx.KindOf(err))
	})

	t.Run("answer has no data", func(t *testing.T) {
		err := read(respond(http.StatusOK, `{"data":null}`, nil))
		assert.Equal(t, llx.ErrorKind_ERROR_KIND_MALFORMED_DATA, llx.KindOf(err))
	})
}

// Synthetic: a refused connection, as from a wrong port.
func TestTransportErrorUnavailable(t *testing.T) {
	srv := httptest.NewServer(http.NotFoundHandler())
	addr := srv.URL
	srv.Close()

	client, err := NewClient(ClientOptions{Address: addr, Token: "t"})
	require.NoError(t, err)
	_, err = client.Health(context.Background())
	require.Error(t, err)
	assert.Equal(t, llx.ErrorKind_ERROR_KIND_UNAVAILABLE, llx.KindOf(err))
	assert.False(t, IsNotFound(err), "a transport error is not an answer of the API")
}

// Synthetic: a standby that redirects to another host. The token must stay
// with the configured address.
func TestClientDoesNotFollowRedirects(t *testing.T) {
	var hits atomic.Int32
	var leaked atomic.Value
	active := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		leaked.Store(r.Header.Get("X-Vault-Token"))
		_, _ = w.Write([]byte(`{"data":{}}`))
	}))
	defer active.Close()
	standby := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, active.URL+r.URL.Path, http.StatusTemporaryRedirect)
	}))
	defer standby.Close()

	client, err := NewClient(ClientOptions{Address: standby.URL, Token: "s.token"})
	require.NoError(t, err)
	var out map[string]any
	err = client.Read(context.Background(), "sys/mounts", &out)
	require.Error(t, err)
	assert.Equal(t, llx.ErrorKind_ERROR_KIND_UNAVAILABLE, llx.KindOf(err))
	assert.Contains(t, err.Error(), active.URL, "the error names where the standby pointed")
	assert.Zero(t, hits.Load(), "the redirect target must not be called")
	assert.Nil(t, leaked.Load())
}

// Synthetic: TLS against a local server with a certificate of its own CA.
func TestClientTLS(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"version":"2.0.0","initialized":true}`))
	}))
	defer srv.Close()
	ctx := context.Background()

	t.Run("unknown CA is refused", func(t *testing.T) {
		client, err := NewClient(ClientOptions{Address: srv.URL, Token: "t"})
		require.NoError(t, err)
		_, err = client.Health(ctx)
		require.Error(t, err)
		var unknown x509.UnknownAuthorityError
		assert.True(t, errors.As(err, &unknown), "got %v", err)
		assert.Equal(t, llx.ErrorKind_ERROR_KIND_UNSPECIFIED, llx.KindOf(err), "the server answered, it is not unavailable")
	})

	t.Run("CA certificate file", func(t *testing.T) {
		caFile := filepath.Join(t.TempDir(), "ca.pem")
		pemBytes := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw})
		require.NoError(t, os.WriteFile(caFile, pemBytes, 0o600))

		client, err := NewClient(ClientOptions{Address: srv.URL, Token: "t", CACert: caFile})
		require.NoError(t, err)
		health, err := client.Health(ctx)
		require.NoError(t, err)
		assert.Equal(t, "2.0.0", health.Version)
	})

	t.Run("insecure", func(t *testing.T) {
		client, err := NewClient(ClientOptions{Address: srv.URL, Token: "t", Insecure: true})
		require.NoError(t, err)
		_, err = client.Health(ctx)
		require.NoError(t, err)
	})

	t.Run("CA file without a certificate", func(t *testing.T) {
		caFile := filepath.Join(t.TempDir(), "empty.pem")
		require.NoError(t, os.WriteFile(caFile, []byte("not a certificate"), 0o600))
		_, err := NewClient(ClientOptions{Address: srv.URL, Token: "t", CACert: caFile})
		assert.ErrorContains(t, err, "no certificate found")

		_, err = NewClient(ClientOptions{Address: srv.URL, Token: "t", CACert: filepath.Join(t.TempDir(), "missing.pem")})
		assert.ErrorContains(t, err, "cannot read the CA certificate")
	})
}

// Synthetic: the message Vault's router gives for an unknown mount; no fixture
// was captured. An empty list has no message (see pki_empty-certs.json).
func TestNotFoundWithMessageIsNotEmpty(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNotFound)
		_, _ = w.Write([]byte(`{"errors":["no handler for route \"gone/keys\". route entry not found."]}`))
	}))
	defer srv.Close()
	client, err := NewClient(ClientOptions{Address: srv.URL, Token: "t"})
	require.NoError(t, err)

	_, err = client.List(context.Background(), "gone/keys")
	assert.ErrorIs(t, err, llx.ErrNotFound, "a mount that does not exist is not an empty one")
	assert.True(t, IsNotFound(err))

	_, err = client.AuthConfig(context.Background(), "gone/")
	assert.ErrorIs(t, err, llx.ErrNotFound, "a method that does not exist is not an unconfigured one")
}
