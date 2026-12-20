// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package connection

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/inventory"
	"go.mondoo.com/mql/providers-sdk/v1/vault"
)

func clearEnv(t *testing.T) {
	t.Helper()
	for _, e := range []string{EnvAPIUser, EnvAPIKey, EnvUsername, EnvClientIP, EnvSandbox} {
		t.Setenv(e, "")
	}
}

func testConf(baseURL string) *inventory.Config {
	return &inventory.Config{
		Credentials: []*vault.Credential{vault.NewPasswordCredential("apiuser", "SECRET-API-KEY")},
		Options:     map[string]string{OptionBaseURL: baseURL, OptionClientIP: "203.0.113.7"},
	}
}

func newTestConn(t *testing.T, srv *httptest.Server) *NamecheapConnection {
	t.Helper()
	clearEnv(t)
	conn, err := NewNamecheapConnection(1, &inventory.Asset{}, testConf(srv.URL))
	require.NoError(t, err)
	conn.SetSleep(func(time.Duration) {})
	return conn
}

func TestGetCredentials(t *testing.T) {
	t.Run("config credential wins over the environment", func(t *testing.T) {
		clearEnv(t)
		t.Setenv(EnvAPIUser, "env-user")
		t.Setenv(EnvAPIKey, "env-key")
		conf := &inventory.Config{Credentials: []*vault.Credential{vault.NewPasswordCredential("flag-user", "flag-key")}}
		user, key := GetCredentials(conf)
		assert.Equal(t, "flag-user", user)
		assert.Equal(t, "flag-key", key)
	})

	t.Run("environment fills in when no flag is given", func(t *testing.T) {
		clearEnv(t)
		t.Setenv(EnvAPIUser, "env-user")
		t.Setenv(EnvAPIKey, "env-key")
		user, key := GetCredentials(&inventory.Config{})
		assert.Equal(t, "env-user", user)
		assert.Equal(t, "env-key", key)
	})

	t.Run("a flag for the user alone keeps the key from the environment", func(t *testing.T) {
		clearEnv(t)
		t.Setenv(EnvAPIKey, "env-key")
		conf := &inventory.Config{Credentials: []*vault.Credential{vault.NewPasswordCredential("flag-user", "")}}
		user, key := GetCredentials(conf)
		assert.Equal(t, "flag-user", user)
		assert.Equal(t, "env-key", key)
	})
}

func TestNewNamecheapConnection(t *testing.T) {
	t.Run("missing key names the flags", func(t *testing.T) {
		clearEnv(t)
		_, err := NewNamecheapConnection(1, &inventory.Asset{}, &inventory.Config{
			Credentials: []*vault.Credential{vault.NewPasswordCredential("apiuser", "")},
		})
		require.Error(t, err)
		assert.Contains(t, err.Error(), "--api-key")
	})

	t.Run("missing client ip names the flag", func(t *testing.T) {
		clearEnv(t)
		_, err := NewNamecheapConnection(1, &inventory.Asset{}, &inventory.Config{
			Credentials: []*vault.Credential{vault.NewPasswordCredential("apiuser", "key")},
		})
		require.Error(t, err)
		assert.Contains(t, err.Error(), "--client-ip")
	})

	t.Run("an IPv6 client ip is refused", func(t *testing.T) {
		clearEnv(t)
		conf := testConf("")
		conf.Options[OptionClientIP] = "2001:db8::1"
		_, err := NewNamecheapConnection(1, &inventory.Asset{}, conf)
		require.Error(t, err)
		assert.Contains(t, err.Error(), "IPv4")
	})

	t.Run("username defaults to the API user", func(t *testing.T) {
		clearEnv(t)
		conn, err := NewNamecheapConnection(1, &inventory.Asset{}, testConf(""))
		require.NoError(t, err)
		assert.Equal(t, "apiuser", conn.Username())
		assert.Equal(t, "apiuser", conn.AccountID())
		assert.False(t, conn.IsSandbox())
	})

	t.Run("username and client ip from the environment", func(t *testing.T) {
		clearEnv(t)
		t.Setenv(EnvUsername, "owner")
		t.Setenv(EnvClientIP, "198.51.100.4")
		conn, err := NewNamecheapConnection(1, &inventory.Asset{}, &inventory.Config{
			Credentials: []*vault.Credential{vault.NewPasswordCredential("apiuser", "key")},
		})
		require.NoError(t, err)
		assert.Equal(t, "owner", conn.Username())
		assert.Equal(t, "198.51.100.4", conn.clientIP)
	})

	t.Run("sandbox gets its own endpoint and account id", func(t *testing.T) {
		clearEnv(t)
		t.Setenv(EnvSandbox, "true")
		conf := testConf("")
		delete(conf.Options, OptionBaseURL)
		conn, err := NewNamecheapConnection(1, &inventory.Asset{}, conf)
		require.NoError(t, err)
		assert.True(t, conn.IsSandbox())
		assert.Equal(t, SandboxURL, conn.baseURL)
		assert.Equal(t, "sandbox-apiuser", conn.AccountID())
	})
}

func TestBaseURL(t *testing.T) {
	clearEnv(t)
	assert.Equal(t, ProductionURL, BaseURL(&inventory.Config{}))
	assert.Equal(t, SandboxURL, BaseURL(&inventory.Config{Options: map[string]string{OptionSandbox: "true"}}))
	assert.Equal(t, ProductionURL, BaseURL(&inventory.Config{Options: map[string]string{OptionSandbox: "false"}}))
	assert.Equal(t, "http://x", BaseURL(&inventory.Config{Options: map[string]string{OptionSandbox: "true", OptionBaseURL: "http://x"}}))
}

type lockResult struct {
	Result struct {
		Status string `xml:"RegistrarLockStatus,attr"`
	} `xml:"DomainGetRegistrarLockResult"`
}

// Synthetic: from the example response of
// https://www.namecheap.com/support/api/methods/domains/get-registrar-lock/
// (mirrored in the namecheap/go-namecheap-sdk test fixtures); no target
// showed this.
const registrarLockOK = `<?xml version="1.0" encoding="utf-8"?>
<ApiResponse Status="OK" xmlns="http://api.namecheap.com/xml.response">
	<Errors />
	<Warnings />
	<RequestedCommand>namecheap.domains.getRegistrarLock</RequestedCommand>
	<CommandResponse Type="namecheap.domains.getRegistrarLock">
		<DomainGetRegistrarLockResult Domain="example.com" RegistrarLockStatus="true" />
	</CommandResponse>
	<Server>PHX01SBAPIEXT06</Server>
	<GMTTimeDifference>--4:00</GMTTimeDifference>
	<ExecutionTime>0.5</ExecutionTime>
</ApiResponse>`

// Synthetic: error envelope per https://www.namecheap.com/support/api/intro/
// (Status="ERROR" with numbered <Error> elements); the number and text are
// the documented "Parameter RequestIP is invalid" global error. No target
// showed this.
const ipRefused = `<?xml version="1.0" encoding="utf-8"?>
<ApiResponse Status="ERROR" xmlns="http://api.namecheap.com/xml.response">
	<Errors>
		<Error Number="1011150">Invalid request IP: 203.0.113.7</Error>
	</Errors>
	<Warnings />
	<RequestedCommand />
	<Server>PHX01SBAPIEXT05</Server>
	<GMTTimeDifference>--5:00</GMTTimeDifference>
	<ExecutionTime>0</ExecutionTime>
</ApiResponse>`

func TestCallSendsGlobalParameters(t *testing.T) {
	var got url.Values
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		assert.Equal(t, http.MethodGet, r.Method)
		got = r.URL.Query()
		_, _ = w.Write([]byte(registrarLockOK))
	}))
	defer srv.Close()

	conn := newTestConn(t, srv)
	res, err := Call[lockResult](context.Background(), conn, "namecheap.domains.getRegistrarLock", url.Values{"DomainName": {"example.com"}})
	require.NoError(t, err)
	assert.Equal(t, "true", res.Result.Status)

	assert.Equal(t, "apiuser", got.Get("ApiUser"))
	assert.Equal(t, "SECRET-API-KEY", got.Get("ApiKey"))
	assert.Equal(t, "apiuser", got.Get("UserName"))
	assert.Equal(t, "203.0.113.7", got.Get("ClientIp"))
	assert.Equal(t, "namecheap.domains.getRegistrarLock", got.Get("Command"))
	assert.Equal(t, "example.com", got.Get("DomainName"))
}

func TestCallErrorEnvelope(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(ipRefused))
	}))
	defer srv.Close()

	_, err := Call[lockResult](context.Background(), newTestConn(t, srv), "namecheap.domains.getRegistrarLock", nil)
	require.Error(t, err)
	var apiErr *APIError
	require.True(t, errors.As(err, &apiErr))
	assert.Equal(t, 1011150, apiErr.Number)
	assert.Equal(t, "Invalid request IP: 203.0.113.7", apiErr.Message)
	assert.Equal(t, llx.ErrorKind_ERROR_KIND_FORBIDDEN, llx.KindOf(err))
	assert.Contains(t, err.Error(), "whitelisted")
	assert.NotContains(t, err.Error(), "SECRET-API-KEY")
}

func TestDecodeMalformed(t *testing.T) {
	_, err := Decode[lockResult]("namecheap.domains.getRegistrarLock", []byte("<html>gateway</html>"))
	require.Error(t, err)
	assert.Equal(t, llx.ErrorKind_ERROR_KIND_MALFORMED_DATA, llx.KindOf(err))
}

func TestErrorFromEnvelopeJoinsMessages(t *testing.T) {
	e := errorFromEnvelope("cmd", []apiErrorElem{{Number: " 2019166 ", Message: "Domain not found"}, {Number: "1", Message: " second "}})
	assert.Equal(t, 2019166, e.Number)
	assert.Equal(t, "Domain not found; second", e.Message)
	assert.Equal(t, "no error message", errorFromEnvelope("cmd", nil).Message)
}

func TestRateLimitRetry(t *testing.T) {
	t.Run("405 is retried and then succeeds", func(t *testing.T) {
		calls := 0
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			calls++
			if calls <= 2 {
				w.WriteHeader(http.StatusMethodNotAllowed)
				return
			}
			_, _ = w.Write([]byte(registrarLockOK))
		}))
		defer srv.Close()

		conn := newTestConn(t, srv)
		var waits []time.Duration
		conn.SetSleep(func(d time.Duration) { waits = append(waits, d) })
		_, err := Call[lockResult](context.Background(), conn, "namecheap.domains.getRegistrarLock", nil)
		require.NoError(t, err)
		assert.Equal(t, 3, calls)
		assert.Equal(t, []time.Duration{rateLimitFallbackWait, rateLimitFallbackWait}, waits)
	})

	t.Run("persistent 405 is TooManyRequests with the Retry-After hint", func(t *testing.T) {
		calls := 0
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			calls++
			w.Header().Set("Retry-After", "7")
			w.WriteHeader(http.StatusMethodNotAllowed)
		}))
		defer srv.Close()

		_, err := Call[lockResult](context.Background(), newTestConn(t, srv), "namecheap.domains.getRegistrarLock", nil)
		require.Error(t, err)
		assert.Equal(t, maxRateLimitRetries+1, calls)
		assert.Equal(t, llx.ErrorKind_ERROR_KIND_TOO_MANY_REQUESTS, llx.KindOf(err))
	})

	t.Run("503 is retried then Unavailable", func(t *testing.T) {
		calls := 0
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			calls++
			w.WriteHeader(http.StatusServiceUnavailable)
		}))
		defer srv.Close()

		_, err := Call[lockResult](context.Background(), newTestConn(t, srv), "namecheap.domains.getRegistrarLock", nil)
		require.Error(t, err)
		assert.Equal(t, maxServerErrorRetries+1, calls)
		assert.Equal(t, llx.ErrorKind_ERROR_KIND_UNAVAILABLE, llx.KindOf(err))
	})
}

func TestTransportErrorHidesAPIKey(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	conn := newTestConn(t, srv)
	srv.Close() // connection refused from here on

	_, err := Call[lockResult](context.Background(), conn, "namecheap.domains.getRegistrarLock", nil)
	require.Error(t, err)
	assert.NotContains(t, err.Error(), "SECRET-API-KEY")
	assert.NotContains(t, err.Error(), "ApiKey")
	assert.Contains(t, err.Error(), "namecheap.domains.getRegistrarLock")
}
