// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package tokenauth

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Synthetic: the default transport sends every request to a proxy; no target
// showed this. HTTP_PROXY itself cannot be used here, because Go reads it once
// per process and never applies it to a loopback address.
func TestTokenRequestsConnectDirectly(t *testing.T) {
	var proxied atomic.Int32
	proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		proxied.Add(1)
		w.WriteHeader(http.StatusTeapot)
	}))
	t.Cleanup(proxy.Close)
	proxyURL, err := url.Parse(proxy.URL)
	require.NoError(t, err)

	saved := http.DefaultTransport
	t.Cleanup(func() { http.DefaultTransport = saved })
	withProxy := saved.(*http.Transport).Clone()
	withProxy.Proxy = http.ProxyURL(proxyURL)
	http.DefaultTransport = withProxy

	t.Run("app service", func(t *testing.T) {
		clearAzureEnv(t)
		server, _ := tokenServer(t, "the-token")
		t.Setenv(envIdentityEndpoint, server.URL)
		t.Setenv(envIdentityHeader, "header-value")

		token, err := (&AzureTokenProvider{}).GetToken(context.Background(), testResource)
		require.NoError(t, err)
		assert.Equal(t, "the-token", token)
		assert.Zero(t, proxied.Load())
	})

	t.Run("gcp", func(t *testing.T) {
		proxied.Store(0)
		// The metadata server does not exist here, so only the path of the
		// request can be checked.
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		_, err := (&GCPTokenProvider{}).GetToken(ctx, "audience")
		if err == nil {
			t.Skip("runs on GCP")
		}
		assert.Zero(t, proxied.Load())
	})
}
