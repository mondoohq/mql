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
	"errors"
	"math/big"
	"net"
	"os"
	"testing"
	"time"
)

// handshakeWith runs a TLS handshake between the TLS config the connector
// hands the driver and a local listener pinned to serverCfg. It returns the
// server's leaf certificate.
//
// Synthetic: a local TLS listener stands in for SQL Server; the handshake
// parameters are pinned on the server side so each one is known.
func handshakeWith(t *testing.T, c *MssqlConnection, serverCfg *tls.Config) *x509.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "sql.example.com"},
		DNSNames:     []string{"sql.example.com"},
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

	clientCfg := connectorTLSConfig(t, c)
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

// connectorTLSConfig returns the TLS config the connector hands the driver.
func connectorTLSConfig(t *testing.T, c *MssqlConnection) *tls.Config {
	t.Helper()
	cfg, err := c.driverConfig(c.dsn())
	if err != nil {
		t.Fatal(err)
	}
	if cfg.TLSConfig == nil {
		t.Fatal("DSN has no TLS config")
	}
	return cfg.TLSConfig
}

func testConn(encrypt string) *MssqlConnection {
	return &MssqlConnection{
		host: "sql.example.com", port: 1433, user: "sa", password: "x",
		auth: "sql", encrypt: encrypt, trustCert: true,
	}
}

func TestTLSSessionRecordedFromHandshake(t *testing.T) {
	// TLS 1.2 picks the group in ServerKeyExchange, after the certificate
	// check where the session is read, so the group stays empty.
	t.Run("TLS 1.2 with a pinned suite", func(t *testing.T) {
		c := testConn("mandatory")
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
		c := testConn("mandatory")
		cfg := &tls.Config{
			MinVersion:       tls.VersionTLS13,
			CurvePreferences: []tls.CurveID{tls.X25519MLKEM768},
		}
		handshakeWith(t, c, cfg)
		session, ok := c.TLSSession()
		if !ok {
			t.Fatal("no TLS session recorded")
		}
		if session.Version != "TLS 1.3" || session.KeyExchangeGroup != "X25519MLKEM768" {
			t.Errorf("session = %+v", session)
		}
	})
}

func TestConnectorTLSHook(t *testing.T) {
	// Synthetic: encrypt=disable gives the driver no TLS config, so the
	// connector must not fail and nothing is recorded.
	c := testConn("disable")
	cfg, err := c.driverConfig(c.dsn())
	if err != nil {
		t.Fatal(err)
	}
	if cfg.TLSConfig != nil {
		t.Error("encrypt=disable gave the driver a TLS config")
	}
	if _, ok := c.TLSSession(); ok {
		t.Error("a session was recorded without a handshake")
	}
}

func TestChainVerifyConnection(t *testing.T) {
	// Synthetic: an existing hook that rejects must still reject, and the
	// recorder must not run after it.
	recorded := false
	record := func(tls.ConnectionState) error { recorded = true; return nil }
	reject := func(tls.ConnectionState) error { return errors.New("rejected") }

	if err := chainVerifyConnection(reject, record)(tls.ConnectionState{}); err == nil {
		t.Error("existing hook's rejection was dropped")
	}
	if recorded {
		t.Error("recorder ran after the existing hook rejected")
	}
	if err := chainVerifyConnection(nil, record)(tls.ConnectionState{}); err != nil || !recorded {
		t.Errorf("recorder alone: err=%v recorded=%v", err, recorded)
	}
}

func TestTLSSessionAbsentWithoutHandshake(t *testing.T) {
	c := testConn("mandatory")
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

// Measured: the certificate SQL Server 2017 (14.0.3580.5) on Linux generated
// for itself, 2026-12-21. Its serial number is negative, which crypto/x509
// accepts only with the godebug setting in go.mod.
func TestSelfSignedCertificateWithNegativeSerial(t *testing.T) {
	der, err := os.ReadFile("testdata/sqlserver2017-self-signed.der")
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("a server with this certificate cannot be scanned: %v", err)
	}
	if cert.SerialNumber.Sign() >= 0 {
		t.Errorf("serial number = %v, want a negative one", cert.SerialNumber)
	}
}
