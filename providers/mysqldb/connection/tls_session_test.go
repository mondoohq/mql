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
	"testing"
	"time"
)

// handshakeWith runs a TLS handshake between the connection's own client
// config and a local listener pinned to serverCfg, the way the driver does
// after the MySQL greeting. It returns the server's leaf certificate.
//
// Synthetic: a local TLS listener stands in for the server; the handshake
// parameters are pinned on the server side so each one is known.
func handshakeWith(t *testing.T, c *MysqldbConnection, serverCfg *tls.Config) *x509.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "db.example.com"},
		DNSNames:     []string{"db.example.com"},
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
	serverCfg.Certificates = []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key, Leaf: leaf}}

	clientCfg, _, err := c.tlsConfig()
	if err != nil {
		t.Fatal(err)
	}
	clientConn, serverConn := net.Pipe()
	defer clientConn.Close()
	defer serverConn.Close()
	done := make(chan error, 1)
	go func() { done <- tls.Server(serverConn, serverCfg).Handshake() }()
	if err := tls.Client(clientConn, clientCfg).Handshake(); err != nil {
		t.Fatal(err)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	return leaf
}

func TestTLSSessionRecordedFromHandshake(t *testing.T) {
	// TLS 1.2 picks the group in ServerKeyExchange, after the certificate
	// check where the session is read, so the group stays empty.
	t.Run("TLS 1.2 with a pinned suite", func(t *testing.T) {
		c := &MysqldbConnection{tlsMode: "skip-verify"}
		leaf := handshakeWith(t, c, &tls.Config{
			MinVersion:       tls.VersionTLS12,
			MaxVersion:       tls.VersionTLS12,
			CipherSuites:     []uint16{tls.TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384},
			CurvePreferences: []tls.CurveID{tls.CurveP384},
		})
		session, ok := c.TLSSession()
		if !ok {
			t.Fatal("no TLS session recorded")
		}
		if session.Version != "TLS 1.2" || session.CipherSuite != "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384" || session.KeyExchangeGroup != "" {
			t.Errorf("session = %+v", session)
		}
		if len(session.Certificates) != 1 || string(session.Certificates[0].Raw) != string(leaf.Raw) {
			t.Errorf("certificates = %d, want the server leaf", len(session.Certificates))
		}
	})

	t.Run("TLS 1.3 with the hybrid post-quantum group", func(t *testing.T) {
		c := &MysqldbConnection{tlsMode: "preferred"}
		handshakeWith(t, c, &tls.Config{
			MinVersion:       tls.VersionTLS13,
			CurvePreferences: []tls.CurveID{tls.X25519MLKEM768},
		})
		session, ok := c.TLSSession()
		if !ok {
			t.Fatal("no TLS session recorded")
		}
		if session.Version != "TLS 1.3" || session.KeyExchangeGroup != "X25519MLKEM768" {
			t.Errorf("session = %+v", session)
		}
	})
}

func TestTLSSessionAbsentWithoutHandshake(t *testing.T) {
	c := &MysqldbConnection{tlsMode: "preferred"}
	if session, ok := c.TLSSession(); ok || session.Certificates != nil {
		t.Errorf("TLSSession() = %+v, %v; want none", session, ok)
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
		{tls.SecP256r1MLKEM768, "SecP256r1MLKEM768"},
	}
	for _, tt := range tests {
		if got := keyExchangeGroupName(tt.id); got != tt.want {
			t.Errorf("keyExchangeGroupName(%d) = %q, want %q", uint16(tt.id), got, tt.want)
		}
	}
}
