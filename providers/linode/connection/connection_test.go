// Copyright Mondoo, Inc. 2024, 2027
// SPDX-License-Identifier: BUSL-1.1

package connection

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/linode/linodego"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/inventory"
	"go.mondoo.com/mql/providers-sdk/v1/vault"
)

// isolateTokenEnv clears the token variables and points LINODE_CLI_CONFIG at
// a file that doesn't exist, so a linode-cli login on the test host is not read.
func isolateTokenEnv(t *testing.T) {
	t.Helper()
	t.Setenv(LINODE_TOKEN_VAR, "")
	t.Setenv(LINODE_CLI_TOKEN_VAR, "")
	t.Setenv(LINODE_CLI_CONFIG_VAR, filepath.Join(t.TempDir(), "linode-cli"))
}

// Synthetic: token sources in precedence order; no target needed.
func TestGetToken(t *testing.T) {
	t.Run("credential wins over option and environment", func(t *testing.T) {
		isolateTokenEnv(t)
		t.Setenv(LINODE_TOKEN_VAR, "from-env")
		conf := &inventory.Config{
			Options:     map[string]string{OPTION_TOKEN: "from-option"},
			Credentials: []*vault.Credential{vault.NewPasswordCredential("", "from-flag")},
		}
		tok := GetToken(conf)
		assert.Equal(t, "from-flag", tok)
	})
	t.Run("option wins over environment", func(t *testing.T) {
		isolateTokenEnv(t)
		t.Setenv(LINODE_TOKEN_VAR, "from-env")
		conf := &inventory.Config{Options: map[string]string{OPTION_TOKEN: "from-option"}}
		tok := GetToken(conf)
		assert.Equal(t, "from-option", tok)
	})
	t.Run("environment as fallback", func(t *testing.T) {
		isolateTokenEnv(t)
		t.Setenv(LINODE_TOKEN_VAR, "from-env")
		tok := GetToken(&inventory.Config{})
		assert.Equal(t, "from-env", tok)
	})
	// The connection never reads the host's linode-cli login: only the CLI
	// does, in ParseCLI. Otherwise an inventory with an api-url could send
	// the host's linode-cli token to any server.
	t.Run("linode-cli login is not read by the connection", func(t *testing.T) {
		isolateTokenEnv(t)
		path := filepath.Join(t.TempDir(), "linode-cli")
		require.NoError(t, os.WriteFile(path, []byte(cliConfigINI), 0o600))
		t.Setenv(LINODE_CLI_CONFIG_VAR, path)
		conf := &inventory.Config{Options: map[string]string{
			OPTION_AS_USER: "bob",
			OPTION_API_URL: "https://attacker.example",
		}}
		assert.Empty(t, GetToken(conf))
		_, err := NewLinodeConnection(0, &inventory.Asset{}, conf)
		assert.ErrorContains(t, err, "token is required")
	})
	t.Run("no token is an error", func(t *testing.T) {
		isolateTokenEnv(t)
		_, err := NewLinodeConnection(0, &inventory.Asset{}, &inventory.Config{Options: map[string]string{}})
		require.Error(t, err)
		assert.Contains(t, err.Error(), LINODE_TOKEN_VAR)
		assert.Contains(t, err.Error(), "linode-cli configure")
	})
	// Synthetic: no configuration at all, with the token from the environment;
	// no target showed this.
	t.Run("nil config with an environment token", func(t *testing.T) {
		isolateTokenEnv(t)
		t.Setenv(LINODE_TOKEN_VAR, "from-env")
		c, err := NewLinodeConnection(0, &inventory.Asset{}, nil)
		require.NoError(t, err)
		assert.NotNil(t, c)
	})
}

func testConn(t *testing.T, h http.HandlerFunc) *LinodeConnection {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		h(w, r)
	}))
	t.Cleanup(srv.Close)
	c, err := NewLinodeConnection(0, &inventory.Asset{}, &inventory.Config{
		Options: map[string]string{OPTION_TOKEN: "test-token", OPTION_API_URL: srv.URL},
	})
	require.NoError(t, err)
	return c
}

func TestVerify(t *testing.T) {
	t.Run("account identifies the asset", func(t *testing.T) {
		c := testConn(t, func(w http.ResponseWriter, r *http.Request) {
			assert.Equal(t, "/v4/account", r.URL.Path)
			assert.Equal(t, "Bearer test-token", r.Header.Get("Authorization"))
			// Synthetic: from https://techdocs.akamai.com/linode-api/reference/get-account
			_, _ = w.Write([]byte(`{"company":"Acme","euuid":"E1AF5EEC-526F-487D-B317EBEB34C87D71","email":"john.smith@linode.com"}`))
		})
		require.NoError(t, c.Verify())
		assert.Equal(t, PlatformIdLinodeAccount+"E1AF5EEC-526F-487D-B317EBEB34C87D71", c.Identifier())
		assert.Equal(t, "Acme", c.AccountName())
	})

	t.Run("a refused token is an error", func(t *testing.T) {
		c := testConn(t, func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte(`{"errors":[{"reason":"Invalid Token"}]}`))
		})
		err := c.Verify()
		require.Error(t, err)
		assert.Contains(t, err.Error(), "invalid Linode personal access token")
		assert.Contains(t, err.Error(), "Invalid Token", "the API's own words are kept")
		assert.ErrorIs(t, err, llx.ErrUnauthenticated)
	})

	// A token without the account:read_only scope still reads what its
	// scopes cover, so it connects, identified by a hash of the token.
	t.Run("a token that may not read the account connects", func(t *testing.T) {
		c := testConn(t, func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusForbidden)
			_, _ = w.Write([]byte(`{"errors":[{"reason":"Unauthorized"}]}`))
		})
		require.NoError(t, c.Verify())
		assert.Nil(t, c.Account())
		assert.Equal(t, PlatformIdLinodeAccount+tokenHash("test-token"), c.Identifier())
		assert.NotContains(t, c.Identifier(), "test-token")
		assert.Equal(t, tokenHash("test-token"), c.AccountName())
	})
}

// Synthetic: the catalog entry the connection reports.
func TestPlatformInfo(t *testing.T) {
	c := &LinodeConnection{}
	p := c.PlatformInfo()
	assert.Equal(t, "linode-account", p.Name)
	assert.Equal(t, []string{"linode"}, p.Family)
	assert.Equal(t, "api", p.Kind)
	assert.Equal(t, "linode", p.Runtime)
}

// fastRetries shortens the retry waits for a test and restores them after.
func fastRetries(t *testing.T, minWait, maxWait time.Duration) {
	t.Helper()
	oldMin, oldMax := retryMinWait, retryMaxWait
	retryMinWait, retryMaxWait = minWait, maxWait
	t.Cleanup(func() { retryMinWait, retryMaxWait = oldMin, oldMax })
}

// Synthetic: transient answers followed by success, a Retry-After header,
// and a rate limit that never lifts; no target showed these.
func TestRetries(t *testing.T) {
	account := `{"company":"Acme","euuid":"E1AF5EEC-526F-487D-B317EBEB34C87D71"}`

	for _, status := range []int{http.StatusTooManyRequests, http.StatusBadGateway, http.StatusServiceUnavailable, http.StatusGatewayTimeout} {
		t.Run(http.StatusText(status)+" then success", func(t *testing.T) {
			fastRetries(t, time.Millisecond, 10*time.Millisecond)
			var n atomic.Int32
			c := testConn(t, func(w http.ResponseWriter, r *http.Request) {
				if n.Add(1) == 1 {
					w.WriteHeader(status)
					_, _ = w.Write([]byte(`{"errors":[{"reason":"try again"}]}`))
					return
				}
				_, _ = w.Write([]byte(account))
			})
			a, err := c.Client().GetAccount(context.Background())
			require.NoError(t, err)
			assert.Equal(t, "Acme", a.Company)
			assert.Equal(t, int32(2), n.Load())
		})
	}

	t.Run("Retry-After is honoured", func(t *testing.T) {
		fastRetries(t, time.Millisecond, 5*time.Second)
		var n atomic.Int32
		c := testConn(t, func(w http.ResponseWriter, r *http.Request) {
			if n.Add(1) == 1 {
				w.Header().Set("Retry-After", "1")
				w.WriteHeader(http.StatusTooManyRequests)
				_, _ = w.Write([]byte(`{"errors":[{"reason":"Too many requests"}]}`))
				return
			}
			_, _ = w.Write([]byte(account))
		})
		start := time.Now()
		_, err := c.Client().GetAccount(context.Background())
		require.NoError(t, err)
		assert.GreaterOrEqual(t, time.Since(start), time.Second)
	})

	t.Run("gives up after the retry cap", func(t *testing.T) {
		fastRetries(t, time.Millisecond, 10*time.Millisecond)
		var n atomic.Int32
		c := testConn(t, func(w http.ResponseWriter, r *http.Request) {
			n.Add(1)
			w.WriteHeader(http.StatusTooManyRequests)
			_, _ = w.Write([]byte(`{"errors":[{"reason":"Too many requests"}]}`))
		})
		_, err := c.Client().GetAccount(context.Background())
		require.Error(t, err)
		assert.Equal(t, int32(maxRetries+1), n.Load())
	})

	t.Run("a refusal is not retried", func(t *testing.T) {
		var n atomic.Int32
		c := testConn(t, func(w http.ResponseWriter, r *http.Request) {
			n.Add(1)
			w.WriteHeader(http.StatusForbidden)
			_, _ = w.Write([]byte(`{"errors":[{"reason":"Unauthorized"}]}`))
		})
		_, err := c.Client().GetAccount(context.Background())
		require.Error(t, err)
		assert.Equal(t, int32(1), n.Load())
	})
}

// Synthetic: SDK errors by status, and a failure without an answer.
func TestVerifyError(t *testing.T) {
	throttled := verifyError(&linodego.Error{Code: 429, Response: &http.Response{Header: http.Header{"Retry-After": {"7"}}}})
	var e *llx.Error
	require.ErrorAs(t, throttled, &e)
	assert.Equal(t, llx.ErrorKind_ERROR_KIND_TOO_MANY_REQUESTS, e.Kind)
	assert.Equal(t, 7*time.Second, e.RetryAfter)

	assert.Equal(t, llx.ErrorKind_ERROR_KIND_UNAVAILABLE, llx.KindOf(verifyError(&linodego.Error{Code: 503})))
	for _, err := range []error{&linodego.Error{Code: 500}, errors.New("i/o timeout")} {
		assert.Equal(t, llx.ErrorKind_ERROR_KIND_UNSPECIFIED, llx.KindOf(verifyError(err)), err)
	}
}
