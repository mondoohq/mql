// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package connection

import (
	"crypto/tls"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
)

// newTLSServerConn points a connection at a local HTTPS server pinned to
// serverCfg, skipping verification of its self-signed certificate.
//
// Synthetic: a local TLS listener stands in for the cluster; the handshake
// parameters are pinned on the server side so each one is known.
func newTLSServerConn(t *testing.T, serverCfg *tls.Config, status int) (*OpensearchConnection, *httptest.Server) {
	t.Helper()
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		_, _ = w.Write([]byte(`{}`))
	}))
	srv.TLS = serverCfg
	srv.StartTLS()
	t.Cleanup(srv.Close)

	host, port, err := net.SplitHostPort(srv.Listener.Addr().String())
	if err != nil {
		t.Fatalf("SplitHostPort: %v", err)
	}
	conn := newTestConn(t, map[string]string{
		OptionHost:        host,
		OptionPort:        port,
		OptionScheme:      "https",
		OptionTLSInsecure: "true",
	})
	return conn, srv
}

func TestTLSSession(t *testing.T) {
	t.Run("TLS 1.2 with a pinned suite and curve", func(t *testing.T) {
		conn, srv := newTLSServerConn(t, &tls.Config{
			MinVersion:       tls.VersionTLS12,
			MaxVersion:       tls.VersionTLS12,
			CipherSuites:     []uint16{tls.TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384},
			CurvePreferences: []tls.CurveID{tls.CurveP384},
		}, http.StatusOK)
		session, ok, err := conn.TLSSession()
		if err != nil {
			t.Fatalf("TLSSession: %v", err)
		}
		if !ok {
			t.Fatal("no TLS session read")
		}
		if session.Version != "TLS 1.2" || session.CipherSuite != "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384" || session.KeyExchangeGroup != "secp384r1" {
			t.Errorf("session = %+v", session)
		}
		leaf := srv.Certificate()
		if len(session.Certificates) != 1 || string(session.Certificates[0].Raw) != string(leaf.Raw) {
			t.Errorf("certificates = %d, want the server leaf", len(session.Certificates))
		}
	})

	t.Run("TLS 1.3 with the hybrid post-quantum group", func(t *testing.T) {
		conn, _ := newTLSServerConn(t, &tls.Config{
			MinVersion:       tls.VersionTLS13,
			CurvePreferences: []tls.CurveID{tls.X25519MLKEM768},
		}, http.StatusOK)
		session, ok, err := conn.TLSSession()
		if err != nil || !ok {
			t.Fatalf("TLSSession = %v, %v", ok, err)
		}
		if session.Version != "TLS 1.3" || session.KeyExchangeGroup != "X25519MLKEM768" {
			t.Errorf("session = %+v", session)
		}
	})

	// Synthetic: a credential the cluster refuses still completes the
	// handshake, so the session is readable.
	t.Run("refused request", func(t *testing.T) {
		conn, _ := newTLSServerConn(t, &tls.Config{MinVersion: tls.VersionTLS13}, http.StatusUnauthorized)
		session, ok, err := conn.TLSSession()
		if err != nil || !ok {
			t.Fatalf("TLSSession = %v, %v", ok, err)
		}
		if session.Version != "TLS 1.3" {
			t.Errorf("session = %+v", session)
		}
	})

	// Synthetic: --scheme http gives no session.
	t.Run("plain HTTP", func(t *testing.T) {
		conn := newServerConn(t, func(w http.ResponseWriter, r *http.Request) {
			_, _ = w.Write([]byte(`{}`))
		})
		session, ok, err := conn.TLSSession()
		if err != nil {
			t.Fatalf("TLSSession: %v", err)
		}
		if ok || session.Certificates != nil {
			t.Errorf("TLSSession(plain) = %+v, %v; want none", session, ok)
		}
	})
}

// Synthetic: a state without a completed handshake is not a session.
func TestTLSSessionFromState(t *testing.T) {
	if _, ok := tlsSessionFromState(nil); ok {
		t.Error("a nil state must give no session")
	}
	if _, ok := tlsSessionFromState(&tls.ConnectionState{Version: tls.VersionTLS13}); ok {
		t.Error("a state without a completed handshake must give no session")
	}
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
	}
	for _, tt := range tests {
		if got := keyExchangeGroupName(tt.id); got != tt.want {
			t.Errorf("keyExchangeGroupName(%d) = %q, want %q", tt.id, got, tt.want)
		}
	}
}
