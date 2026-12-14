// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package connection

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

// selfSigned returns a self-signed server certificate for cn.
func selfSigned(t *testing.T, cn string) tls.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: cn},
		DNSNames:     []string{cn},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key, Leaf: leaf}
}

// handshake runs a TLS handshake between clientCfg and a local server pinned
// to serverCfg, and returns the client side and the server's leaf.
//
// Synthetic: a local TLS listener stands in for the server; the handshake
// parameters are pinned on the server side so each one is known.
func handshake(t *testing.T, serverCfg, clientCfg *tls.Config) (*tls.Conn, *x509.Certificate) {
	t.Helper()
	cert := selfSigned(t, "node.example.com")
	serverCfg.Certificates = []tls.Certificate{cert}
	clientConn, serverConn := net.Pipe()
	t.Cleanup(func() { clientConn.Close(); serverConn.Close() })
	done := make(chan error, 1)
	go func() { done <- tls.Server(serverConn, serverCfg).Handshake() }()
	client := tls.Client(clientConn, clientCfg)
	if err := client.Handshake(); err != nil {
		t.Fatal(err)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	return client, cert.Leaf
}

func TestTLSSessionFromConn(t *testing.T) {
	t.Run("TLS 1.2 with a pinned suite and curve", func(t *testing.T) {
		conn, leaf := handshake(t, &tls.Config{
			MinVersion:       tls.VersionTLS12,
			MaxVersion:       tls.VersionTLS12,
			CipherSuites:     []uint16{tls.TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384},
			CurvePreferences: []tls.CurveID{tls.CurveP384},
		}, &tls.Config{InsecureSkipVerify: true}) //nolint:gosec // the test server is self-signed
		session, ok := tlsSessionFromConn(conn)
		if !ok {
			t.Fatal("no TLS session read")
		}
		if session.Version != "TLS 1.2" || session.CipherSuite != "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384" || session.KeyExchangeGroup != "secp384r1" {
			t.Errorf("session = %+v", session)
		}
		if len(session.Certificates) != 1 || string(session.Certificates[0].Raw) != string(leaf.Raw) {
			t.Errorf("certificates = %d, want the server leaf", len(session.Certificates))
		}
	})

	t.Run("TLS 1.3 with the hybrid post-quantum group", func(t *testing.T) {
		conn, _ := handshake(t, &tls.Config{
			MinVersion:       tls.VersionTLS13,
			CurvePreferences: []tls.CurveID{tls.X25519MLKEM768},
		}, &tls.Config{InsecureSkipVerify: true}) //nolint:gosec // the test server is self-signed
		session, ok := tlsSessionFromConn(conn)
		if !ok {
			t.Fatal("no TLS session read")
		}
		if session.Version != "TLS 1.3" || session.KeyExchangeGroup != "X25519MLKEM768" {
			t.Errorf("session = %+v", session)
		}
	})

	// Synthetic: the driver keeps the plain socket when the server declines TLS.
	t.Run("plain connection", func(t *testing.T) {
		a, b := net.Pipe()
		defer a.Close()
		defer b.Close()
		if session, ok := tlsSessionFromConn(a); ok || session.Certificates != nil {
			t.Errorf("tlsSessionFromConn(plain) = %+v, %v; want none", session, ok)
		}
	})

	// Synthetic: a TLS client whose handshake has not run yet.
	t.Run("handshake not complete", func(t *testing.T) {
		a, b := net.Pipe()
		defer a.Close()
		defer b.Close()
		if _, ok := tlsSessionFromConn(tls.Client(a, &tls.Config{})); ok {
			t.Error("a TLS connection without a completed handshake must give no session")
		}
	})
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

// Synthetic: the YCQL session's TLS configuration keeps the chain of the
// first handshake, through the configuration tlsConfig builds.
func TestRecordYCQLCertificates(t *testing.T) {
	conn := testConn(t, "127.0.0.1", map[string]string{OptionYCQLTLS: "true", OptionTLSInsecure: "true"})
	cfg, err := conn.tlsConfig("127.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	cfg.VerifyConnection = conn.recordYCQLCertificates
	_, first := handshake(t, &tls.Config{}, cfg)
	_, _ = handshake(t, &tls.Config{}, cfg)
	conn.ycqlTLSMu.Lock()
	got := conn.ycqlCerts
	conn.ycqlTLSMu.Unlock()
	if len(got) != 1 || string(got[0].Raw) != string(first.Raw) {
		t.Errorf("recorded %d certificates, want the first server's leaf", len(got))
	}

	// Without ycql-tls the scan's YCQL connection is plain: no chain.
	plain := testConn(t, "127.0.0.1", nil)
	if certs, ok, err := plain.YCQLCertificates(); ok || certs != nil || err != nil {
		t.Errorf("plain YCQL = %v, %v, %v; want none", certs, ok, err)
	}
}

// Synthetic: an httptest TLS server stands in for a master's web server; its
// chain is read from the scan's own HTTPS request for the flags.
func TestWebserverCertificates(t *testing.T) {
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/v1/varz" {
			_, _ = w.Write([]byte(`{"flags":[{"name":"label","value":"tls","type":"Custom"}]}`))
			return
		}
		http.NotFound(w, r)
	}))
	cert := selfSigned(t, "master.example.com")
	srv.TLS = &tls.Config{Certificates: []tls.Certificate{cert}}
	srv.StartTLS()
	t.Cleanup(srv.Close)
	addr := srv.Listener.Addr().String()

	conn := testConn(t, "127.0.0.1", map[string]string{OptionHTTPS: "true", OptionTLSInsecure: "true"})
	certs, ok, err := conn.WebserverCertificates(addr)
	if err != nil || !ok {
		t.Fatalf("WebserverCertificates = %v, %v", ok, err)
	}
	if len(certs) != 1 || certs[0].Subject.CommonName != "master.example.com" {
		t.Errorf("certificates = %v, want the master leaf", certs)
	}

	// Over plain HTTP there is no chain, even for a reachable server.
	plain := testConn(t, "127.0.0.1", nil)
	if certs, ok, err := plain.WebserverCertificates(newServer(t, "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", "plain")); ok || certs != nil || err != nil {
		t.Errorf("plain HTTP = %v, %v, %v; want none", certs, ok, err)
	}
}
