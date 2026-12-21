// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package connection

import (
	"context"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/providers-sdk/v1/inventory"
	"go.mondoo.com/mql/providers-sdk/v1/vault"
)

// Synthetic: a server that answers only the token endpoint and counts requests.
func tokenServer(t *testing.T, tlsServer bool) (*httptest.Server, *atomic.Int32) {
	t.Helper()
	var calls atomic.Int32
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"access_token":"token","expires_in":300}`))
	})
	var srv *httptest.Server
	if tlsServer {
		srv = httptest.NewTLSServer(handler)
	} else {
		srv = httptest.NewServer(handler)
	}
	t.Cleanup(srv.Close)
	return srv, &calls
}

func peerTestConnection(t *testing.T, srv *httptest.Server) *KeycloakConnection {
	t.Helper()
	conf := &inventory.Config{
		Type:        "keycloak",
		Options:     map[string]string{"url": srv.URL, "username": "admin"},
		Credentials: []*vault.Credential{vault.NewPasswordCredential("admin", "pw")},
	}
	conn, err := NewKeycloakConnection(1, &inventory.Asset{}, conf)
	require.NoError(t, err)

	client := &http.Client{Transport: &capturingTransport{base: srv.Client().Transport, capture: conn.peer}}
	conn.client = client
	conn.tokens.client = client
	return conn
}

func TestPeerCertificatesOfAnHTTPSServer(t *testing.T) {
	srv, calls := tokenServer(t, true)
	conn := peerTestConnection(t, srv)

	assert.True(t, conn.IsHTTPS())

	// No request has been made yet, so reading the chain fetches a token.
	chain, err := conn.PeerCertificates(context.Background())
	require.NoError(t, err)
	require.NotEmpty(t, chain)
	assert.Equal(t, srv.Certificate().Raw, chain[0].Raw)
	assert.Equal(t, int32(1), calls.Load())

	// The chain is kept, so a second read costs no request.
	again, err := conn.PeerCertificates(context.Background())
	require.NoError(t, err)
	assert.Equal(t, chain, again)
	assert.Equal(t, int32(1), calls.Load())
}

func TestPeerCertificatesOfAnHTTPServer(t *testing.T) {
	srv, calls := tokenServer(t, false)
	conn := peerTestConnection(t, srv)

	assert.False(t, conn.IsHTTPS())

	chain, err := conn.PeerCertificates(context.Background())
	require.NoError(t, err)
	assert.Empty(t, chain)
	assert.Equal(t, int32(0), calls.Load())
}

func TestPeerCaptureIgnoresAPlainResponse(t *testing.T) {
	p := &peerCapture{}
	p.record(&http.Response{})
	_, captured := p.get()
	assert.False(t, captured)
}
