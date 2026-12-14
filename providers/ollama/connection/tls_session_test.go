// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package connection

import (
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/providers-sdk/v1/inventory"
)

// Synthetic: an httptest TLS server stands in for an Ollama instance behind an
// HTTPS reverse proxy; the handshake parameters are pinned on the server side
// so each one is known. httptest's certificate is issued for 127.0.0.1 by a CA
// that no system trust store knows, so the scan connects with --insecure.
func startTLSServer(t *testing.T, cfg *tls.Config, status int, hits *atomic.Int32) *httptest.Server {
	t.Helper()
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if hits != nil {
			hits.Add(1)
		}
		w.WriteHeader(status)
		if status == http.StatusOK {
			_, _ = w.Write([]byte(`{"version":"0.12.6"}`))
		}
	}))
	srv.TLS = cfg
	srv.StartTLS()
	t.Cleanup(srv.Close)
	return srv
}

func insecure(conf *inventory.Config) { conf.Insecure = true }

func TestTLSSession(t *testing.T) {
	t.Run("TLS 1.2 with a pinned suite and curve", func(t *testing.T) {
		srv := startTLSServer(t, &tls.Config{
			MinVersion:       tls.VersionTLS12,
			MaxVersion:       tls.VersionTLS12,
			CipherSuites:     []uint16{tls.TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384},
			CurvePreferences: []tls.CurveID{tls.CurveP384},
		}, http.StatusOK, nil)
		conn := testConnection(t, srv.URL, insecure)

		session, ok, err := conn.TLSSession(t.Context())
		require.NoError(t, err)
		require.True(t, ok)
		assert.Equal(t, "TLS 1.2", session.Version)
		assert.Equal(t, "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384", session.CipherSuite)
		assert.Equal(t, "secp384r1", session.KeyExchangeGroup)
		require.Len(t, session.Certificates, 1)
		assert.Equal(t, srv.Certificate().Raw, session.Certificates[0].Raw)
		assert.False(t, session.Verified, "an --insecure handshake verifies nothing")
	})

	t.Run("TLS 1.3 with the hybrid post-quantum group", func(t *testing.T) {
		srv := startTLSServer(t, &tls.Config{
			MinVersion:       tls.VersionTLS13,
			CurvePreferences: []tls.CurveID{tls.X25519MLKEM768},
		}, http.StatusOK, nil)
		conn := testConnection(t, srv.URL, insecure)

		session, ok, err := conn.TLSSession(t.Context())
		require.NoError(t, err)
		require.True(t, ok)
		assert.Equal(t, "TLS 1.3", session.Version)
		assert.Equal(t, "X25519MLKEM768", session.KeyExchangeGroup)
	})

	t.Run("reuses the handshake of an earlier request", func(t *testing.T) {
		var hits atomic.Int32
		srv := startTLSServer(t, &tls.Config{}, http.StatusOK, &hits)
		conn := testConnection(t, srv.URL, insecure)

		_, err := conn.AnonymousStatus(t.Context())
		require.NoError(t, err)
		require.Equal(t, int32(1), hits.Load())

		_, ok, err := conn.TLSSession(t.Context())
		require.NoError(t, err)
		require.True(t, ok)
		assert.Equal(t, int32(1), hits.Load(), "no extra request once a probe has handshaked")
	})

	t.Run("the API token goes through the recorder too", func(t *testing.T) {
		srv := startTLSServer(t, &tls.Config{}, http.StatusOK, nil)
		conn := testConnection(t, srv.URL, insecure, func(conf *inventory.Config) {
			conf.Options[TokenOption] = "secret"
		})

		_, ok, err := conn.TLSSession(t.Context())
		require.NoError(t, err)
		assert.True(t, ok)
	})

	t.Run("a refused version call still reports the session", func(t *testing.T) {
		srv := startTLSServer(t, &tls.Config{}, http.StatusUnauthorized, nil)
		conn := testConnection(t, srv.URL, insecure)

		session, ok, err := conn.TLSSession(t.Context())
		require.NoError(t, err)
		require.True(t, ok)
		assert.NotEmpty(t, session.Version)
	})

	t.Run("concurrent callers share one request", func(t *testing.T) {
		var hits atomic.Int32
		srv := startTLSServer(t, &tls.Config{}, http.StatusOK, &hits)
		conn := testConnection(t, srv.URL, insecure)

		var wg sync.WaitGroup
		for range 8 {
			wg.Add(1)
			go func() {
				defer wg.Done()
				_, ok, err := conn.TLSSession(t.Context())
				assert.NoError(t, err)
				assert.True(t, ok)
			}()
		}
		wg.Wait()
		assert.Equal(t, int32(1), hits.Load())
	})

	t.Run("plain HTTP has no session and sends nothing", func(t *testing.T) {
		var hits atomic.Int32
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			hits.Add(1)
		}))
		defer srv.Close()
		conn := testConnection(t, srv.URL, insecure)

		_, ok, err := conn.TLSSession(t.Context())
		require.NoError(t, err)
		assert.False(t, ok)
		assert.Equal(t, int32(0), hits.Load())
	})

	t.Run("an unreachable instance is an error, not a missing session", func(t *testing.T) {
		srv := startTLSServer(t, &tls.Config{}, http.StatusOK, nil)
		url := srv.URL
		srv.Close()
		conn := testConnection(t, url, insecure)

		_, _, err := conn.TLSSession(t.Context())
		assert.Error(t, err)
	})
}

func TestCertificateTrusted(t *testing.T) {
	srv := startTLSServer(t, &tls.Config{}, http.StatusOK, nil)
	conn := testConnection(t, srv.URL, insecure)
	session, ok, err := conn.TLSSession(t.Context())
	require.NoError(t, err)
	require.True(t, ok)

	// httptest's CA is in no system trust store.
	trusted, known := conn.CertificateTrusted(session)
	assert.True(t, known)
	assert.False(t, trusted)

	_, known = conn.CertificateTrusted(TLSSession{})
	assert.False(t, known)

	verified := session
	verified.Verified = true
	trusted, known = conn.CertificateTrusted(verified)
	assert.True(t, known)
	assert.True(t, trusted)
}

func TestChainTrusted(t *testing.T) {
	srv := startTLSServer(t, &tls.Config{}, http.StatusOK, nil)
	leaf := srv.Certificate()
	roots := x509.NewCertPool()
	roots.AddCert(leaf)

	// httptest's certificate is self-signed for 127.0.0.1 and example.com.
	assert.True(t, chainTrusted([]*x509.Certificate{leaf}, "127.0.0.1", roots))
	assert.False(t, chainTrusted([]*x509.Certificate{leaf}, "ollama.internal", roots), "host name mismatch")
	assert.False(t, chainTrusted([]*x509.Certificate{leaf}, "127.0.0.1", x509.NewCertPool()), "unknown root")
	assert.False(t, chainTrusted(nil, "127.0.0.1", roots))
	assert.False(t, chainTrusted([]*x509.Certificate{nil}, "127.0.0.1", roots))
}

func TestEncodeCertificatesPEM(t *testing.T) {
	srv := startTLSServer(t, &tls.Config{}, http.StatusOK, nil)
	leaf := srv.Certificate()

	bundle, err := EncodeCertificatesPEM([]*x509.Certificate{leaf, nil, leaf})
	require.NoError(t, err)

	var blocks []*pem.Block
	rest := []byte(bundle)
	for {
		var b *pem.Block
		b, rest = pem.Decode(rest)
		if b == nil {
			break
		}
		blocks = append(blocks, b)
	}
	require.Len(t, blocks, 2, "nil entries are skipped, order kept")
	assert.Equal(t, "CERTIFICATE", blocks[0].Type)
	assert.Equal(t, leaf.Raw, blocks[0].Bytes)

	empty, err := EncodeCertificatesPEM(nil)
	require.NoError(t, err)
	assert.Empty(t, empty)
}

func TestKeyExchangeGroupName(t *testing.T) {
	tests := []struct {
		id   tls.CurveID
		want string
	}{
		{0, ""},
		{tls.CurveP256, "secp256r1"},
		{tls.CurveP384, "secp384r1"},
		{tls.CurveP521, "secp521r1"},
		{tls.X25519, "x25519"},
		{tls.X25519MLKEM768, "X25519MLKEM768"},
		{tls.SecP256r1MLKEM768, "SecP256r1MLKEM768"},
	}
	for _, tt := range tests {
		assert.Equal(t, tt.want, keyExchangeGroupName(tt.id), "group %d", uint16(tt.id))
	}
}
