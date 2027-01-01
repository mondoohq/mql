// Copyright Mondoo, Inc. 2024, 2027
// SPDX-License-Identifier: BUSL-1.1

package connection

import (
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/fastly/go-fastly/v10/fastly"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/inventory"
	"go.mondoo.com/mql/providers-sdk/v1/vault"
)

// newTestConn builds a connection whose Fastly client talks to srv, without
// going through NewFastlyConnection (which authenticates on connect).
func newTestConn(t *testing.T, srv *httptest.Server) *FastlyConnection {
	t.Helper()
	client, err := fastly.NewClientForEndpoint("test-token", srv.URL)
	require.NoError(t, err)
	return &FastlyConnection{
		client:           client,
		healthCheckCache: map[string][]*fastly.HealthCheck{},
		healthCheckLocks: map[string]*sync.Mutex{},
	}
}

// Concurrent callers for the same service version must trigger exactly one
// upstream list call; the rest read the cache. A different version lists
// again. This guards the per-version dedup in HealthChecks.
func TestHealthChecksDedupPerVersion(t *testing.T) {
	var calls int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		atomic.AddInt64(&calls, 1)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`[{"name":"hc-1"}]`))
	}))
	defer srv.Close()

	conn := newTestConn(t, srv)

	const goroutines = 20
	var wg sync.WaitGroup
	wg.Add(goroutines)
	for i := 0; i < goroutines; i++ {
		go func() {
			defer wg.Done()
			hcs, err := conn.HealthChecks("svc", 1)
			require.NoError(t, err)
			require.Len(t, hcs, 1)
		}()
	}
	wg.Wait()

	require.Equal(t, int64(1), atomic.LoadInt64(&calls), "same version listed more than once")

	// A different version is a different key, so it lists again.
	_, err := conn.HealthChecks("svc", 2)
	require.NoError(t, err)
	require.Equal(t, int64(2), atomic.LoadInt64(&calls))

	// The first version is cached, so no further call.
	_, err = conn.HealthChecks("svc", 1)
	require.NoError(t, err)
	require.Equal(t, int64(2), atomic.LoadInt64(&calls))
}

func TestTokenFromEnv(t *testing.T) {
	// Synthetic: precedence between the go-fastly/Terraform and Fastly CLI names.
	tests := []struct {
		name string
		env  map[string]string
		want string
	}{
		{"none set", map[string]string{}, ""},
		{"api key wins", map[string]string{EnvAPIKeyVar: "key", EnvAPITokenVar: "cli"}, "key"},
		{"cli token", map[string]string{EnvAPITokenVar: "cli"}, "cli"},
		{"blank skipped", map[string]string{EnvAPIKeyVar: " ", EnvAPITokenVar: "cli"}, "cli"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			require.Equal(t, tt.want, tokenFromEnv(func(k string) string { return tt.env[k] }))
		})
	}
}

func TestBaseURLFromEnv(t *testing.T) {
	// Synthetic: precedence between the go-fastly/Terraform and Fastly CLI names.
	tests := []struct {
		name string
		env  map[string]string
		want string
	}{
		{"none set", map[string]string{}, ""},
		{"api url wins", map[string]string{EnvAPIURLVar: "https://a.example.com", EnvAPIEndpointVar: "https://b.example.com"}, "https://a.example.com"},
		{"cli endpoint", map[string]string{EnvAPIEndpointVar: "https://b.example.com"}, "https://b.example.com"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			require.Equal(t, tt.want, baseURLFromEnv(func(k string) string { return tt.env[k] }))
		})
	}
}

// Synthetic: how the API answers the login call; no target showed these.
func TestNewConnectionClassifiesLogin(t *testing.T) {
	connect := func(url, token string) error {
		conf := &inventory.Config{Options: map[string]string{OptionBaseURL: url}}
		if token != "" {
			conf.Credentials = []*vault.Credential{vault.NewPasswordCredential("", token)}
		}
		_, err := NewFastlyConnection(1, &inventory.Asset{}, conf)
		return err
	}
	for status, kind := range map[int]error{
		http.StatusUnauthorized:    llx.ErrUnauthenticated,
		http.StatusForbidden:       llx.ErrForbidden,
		http.StatusTooManyRequests: llx.ErrTooManyRequests,
	} {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(status) }))
		err := connect(srv.URL, "test-token")
		srv.Close()
		require.ErrorIs(t, err, kind)
		require.ErrorContains(t, err, "failed to authenticate with Fastly")
	}

	srv := httptest.NewServer(http.NotFoundHandler())
	srv.Close()
	require.Equal(t, llx.ErrorKind_ERROR_KIND_UNAVAILABLE, llx.KindOf(connect(srv.URL, "test-token")), "nothing listens there")

	t.Setenv(EnvAPIKeyVar, "")
	t.Setenv(EnvAPITokenVar, "")
	require.ErrorIs(t, connect(srv.URL, ""), llx.ErrUnauthenticated, "no token at all")
}
