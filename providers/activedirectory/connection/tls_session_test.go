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
	"strconv"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Synthetic: a local TLS listener stands in for a domain controller; the
// handshake parameters are pinned on the server side so each one is known.
func startTLSListener(t *testing.T, cfg *tls.Config) (string, int, *x509.Certificate) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "dc01.corp.test"},
		DNSNames:     []string{"dc01.corp.test"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	require.NoError(t, err)
	leaf, err := x509.ParseCertificate(der)
	require.NoError(t, err)
	cfg.Certificates = []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key, Leaf: leaf}}

	ln, err := tls.Listen("tcp", "127.0.0.1:0", cfg)
	require.NoError(t, err)
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				if tc, ok := c.(*tls.Conn); ok {
					_ = tc.Handshake()
				}
				buf := make([]byte, 1)
				_, _ = c.Read(buf)
			}(c)
		}
	}()
	host, portStr, err := net.SplitHostPort(ln.Addr().String())
	require.NoError(t, err)
	port, err := strconv.Atoi(portStr)
	require.NoError(t, err)
	return host, port, leaf
}

func TestTLSSessionFromConnLDAPS(t *testing.T) {
	t.Run("TLS 1.2 with a pinned suite and curve", func(t *testing.T) {
		host, port, leaf := startTLSListener(t, &tls.Config{
			MinVersion:       tls.VersionTLS12,
			MaxVersion:       tls.VersionTLS12,
			CipherSuites:     []uint16{tls.TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384},
			CurvePreferences: []tls.CurveID{tls.CurveP384},
		})
		conn, err := dialLDAPHost(host, port, ldapTransportLDAPS, true, 5*time.Second)
		require.NoError(t, err)
		defer conn.Close()

		session, ok := tlsSessionFromConn(conn)
		require.True(t, ok)
		assert.Equal(t, "TLS 1.2", session.Version)
		assert.Equal(t, "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384", session.CipherSuite)
		assert.Equal(t, "secp384r1", session.KeyExchangeGroup)
		require.Len(t, session.Certificates, 1)
		assert.Equal(t, leaf.Raw, session.Certificates[0].Raw)
	})

	t.Run("TLS 1.3 with the hybrid post-quantum group", func(t *testing.T) {
		host, port, _ := startTLSListener(t, &tls.Config{
			MinVersion:       tls.VersionTLS13,
			CurvePreferences: []tls.CurveID{tls.X25519MLKEM768},
		})
		conn, err := dialLDAPHost(host, port, ldapTransportLDAPS, true, 5*time.Second)
		require.NoError(t, err)
		defer conn.Close()

		session, ok := tlsSessionFromConn(conn)
		require.True(t, ok)
		assert.Equal(t, "TLS 1.3", session.Version)
		assert.Contains(t, []string{"TLS_AES_128_GCM_SHA256", "TLS_AES_256_GCM_SHA384", "TLS_CHACHA20_POLY1305_SHA256"}, session.CipherSuite)
		assert.Equal(t, "X25519MLKEM768", session.KeyExchangeGroup)
	})
}

func TestTLSSessionFromConnPlainLDAP(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	defer ln.Close()
	go func() {
		c, err := ln.Accept()
		if err == nil {
			buf := make([]byte, 1)
			_, _ = c.Read(buf)
			c.Close()
		}
	}()
	host, portStr, err := net.SplitHostPort(ln.Addr().String())
	require.NoError(t, err)
	port, err := strconv.Atoi(portStr)
	require.NoError(t, err)

	conn, err := dialLDAPHost(host, port, ldapTransportPlain, false, 5*time.Second)
	require.NoError(t, err)
	defer conn.Close()

	session, ok := tlsSessionFromConn(conn)
	assert.False(t, ok)
	assert.Empty(t, session.Version)
	assert.Nil(t, session.Certificates)

	_, ok = tlsSessionFromConn(nil)
	assert.False(t, ok)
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
		{tls.SecP384r1MLKEM1024, "SecP384r1MLKEM1024"},
	}
	for _, tt := range tests {
		assert.Equal(t, tt.want, keyExchangeGroupName(tt.id), "group %d", uint16(tt.id))
	}
}
