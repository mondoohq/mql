// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package tlsshake

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"net"
	"slices"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// testCertificate returns a self-signed certificate for key.
func testCertificate(t *testing.T, key crypto.Signer) tls.Certificate {
	t.Helper()
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "handshake13.test"},
		DNSNames:     []string{"handshake13.test"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, key.Public(), key)
	require.NoError(t, err)
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}

// serveTLS runs a crypto/tls server with conf and returns its address.
func serveTLS(t *testing.T, conf *tls.Config) string {
	t.Helper()
	listener, err := tls.Listen("tcp", "127.0.0.1:0", conf)
	require.NoError(t, err)
	t.Cleanup(func() { listener.Close() })
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			go func() {
				defer conn.Close()
				_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
				// The client stops after the CertificateVerify, so the
				// handshake fails on this side.
				_ = conn.(*tls.Conn).Handshake()
			}()
		}
	}()
	return listener.Addr().String()
}

func readHandshake13(t *testing.T, addr, serverName string) (*Handshake13, error) {
	t.Helper()
	conn, err := net.DialTimeout("tcp", addr, 5*time.Second)
	require.NoError(t, err)
	defer conn.Close()
	require.NoError(t, conn.SetDeadline(time.Now().Add(5*time.Second)))
	return ReadHandshake13(conn, serverName)
}

// These cases run against Go's crypto/tls server, so they are synthetic: no
// production web server is involved.
func TestReadHandshake13(t *testing.T) {
	mldsa65, err := mldsa.GenerateKey(mldsa.MLDSA65())
	require.NoError(t, err)
	mldsa87, err := mldsa.GenerateKey(mldsa.MLDSA87())
	require.NoError(t, err)
	p256, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	p384, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	require.NoError(t, err)
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	_, edKey, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)

	tests := []struct {
		name      string
		conf      *tls.Config
		publicKey x509.PublicKeyAlgorithm
		signature x509.SignatureAlgorithm
		scheme    tls.SignatureScheme
		group     tls.CurveID
		suite     uint16
	}{
		{
			name:      "ML-DSA-65 certificate",
			conf:      &tls.Config{Certificates: []tls.Certificate{testCertificate(t, mldsa65)}},
			publicKey: x509.MLDSA, signature: x509.MLDSA65, scheme: tls.MLDSA65,
			group: tls.X25519MLKEM768, suite: tls.TLS_AES_128_GCM_SHA256,
		},
		{
			name:      "ML-DSA-87 certificate",
			conf:      &tls.Config{Certificates: []tls.Certificate{testCertificate(t, mldsa87)}},
			publicKey: x509.MLDSA, signature: x509.MLDSA87, scheme: tls.MLDSA87,
			group: tls.X25519MLKEM768, suite: tls.TLS_AES_128_GCM_SHA256,
		},
		{
			name:      "ECDSA P-256 certificate",
			conf:      &tls.Config{Certificates: []tls.Certificate{testCertificate(t, p256)}},
			publicKey: x509.ECDSA, signature: x509.ECDSAWithSHA256, scheme: tls.ECDSAWithP256AndSHA256,
			group: tls.X25519MLKEM768, suite: tls.TLS_AES_128_GCM_SHA256,
		},
		{
			name:      "ECDSA P-384 certificate",
			conf:      &tls.Config{Certificates: []tls.Certificate{testCertificate(t, p384)}},
			publicKey: x509.ECDSA, signature: x509.ECDSAWithSHA384, scheme: tls.ECDSAWithP384AndSHA384,
			group: tls.X25519MLKEM768, suite: tls.TLS_AES_128_GCM_SHA256,
		},
		{
			name:      "RSA certificate",
			conf:      &tls.Config{Certificates: []tls.Certificate{testCertificate(t, rsaKey)}},
			publicKey: x509.RSA, signature: x509.SHA256WithRSA, scheme: tls.PSSWithSHA256,
			group: tls.X25519MLKEM768, suite: tls.TLS_AES_128_GCM_SHA256,
		},
		{
			name:      "Ed25519 certificate",
			conf:      &tls.Config{Certificates: []tls.Certificate{testCertificate(t, edKey)}},
			publicKey: x509.Ed25519, signature: x509.PureEd25519, scheme: tls.Ed25519,
			group: tls.X25519MLKEM768, suite: tls.TLS_AES_128_GCM_SHA256,
		},
		{
			name: "classical key exchange",
			conf: &tls.Config{
				Certificates:     []tls.Certificate{testCertificate(t, mldsa65)},
				CurvePreferences: []tls.CurveID{tls.X25519},
			},
			publicKey: x509.MLDSA, signature: x509.MLDSA65, scheme: tls.MLDSA65,
			group: tls.X25519, suite: tls.TLS_AES_128_GCM_SHA256,
		},
		{
			// The server accepts only P-384, for which the first ClientHello
			// has no key share, so it answers with a HelloRetryRequest.
			name: "HelloRetryRequest",
			conf: &tls.Config{
				Certificates:     []tls.Certificate{testCertificate(t, mldsa65)},
				CurvePreferences: []tls.CurveID{tls.CurveP384},
			},
			publicKey: x509.MLDSA, signature: x509.MLDSA65, scheme: tls.MLDSA65,
			group: tls.CurveP384, suite: tls.TLS_AES_128_GCM_SHA256,
		},
		{
			name: "SecP256r1MLKEM768 only",
			conf: &tls.Config{
				Certificates:     []tls.Certificate{testCertificate(t, mldsa65)},
				CurvePreferences: []tls.CurveID{tls.SecP256r1MLKEM768},
			},
			publicKey: x509.MLDSA, signature: x509.MLDSA65, scheme: tls.MLDSA65,
			group: tls.SecP256r1MLKEM768, suite: tls.TLS_AES_128_GCM_SHA256,
		},
		{
			name: "SecP384r1MLKEM1024 only",
			conf: &tls.Config{
				Certificates:     []tls.Certificate{testCertificate(t, mldsa65)},
				CurvePreferences: []tls.CurveID{tls.SecP384r1MLKEM1024},
			},
			publicKey: x509.MLDSA, signature: x509.MLDSA65, scheme: tls.MLDSA65,
			group: tls.SecP384r1MLKEM1024, suite: tls.TLS_AES_128_GCM_SHA256,
		},
		{
			name: "MLKEM1024 only",
			conf: &tls.Config{
				Certificates:     []tls.Certificate{testCertificate(t, mldsa65)},
				CurvePreferences: []tls.CurveID{tls.MLKEM1024},
			},
			publicKey: x509.MLDSA, signature: x509.MLDSA65, scheme: tls.MLDSA65,
			group: tls.MLKEM1024, suite: tls.TLS_AES_128_GCM_SHA256,
		},
		{
			// A server with a classical and an ML-DSA certificate presents the
			// ML-DSA one to a client that lists ML-DSA first.
			name: "ML-DSA next to an ECDSA certificate",
			conf: &tls.Config{
				Certificates: []tls.Certificate{testCertificate(t, p256), testCertificate(t, mldsa65)},
				GetCertificate: func(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
					if slices.Contains(hello.SignatureSchemes, tls.MLDSA65) {
						cert := testCertificate(t, mldsa65)
						return &cert, nil
					}
					return nil, nil
				},
			},
			publicKey: x509.MLDSA, signature: x509.MLDSA65, scheme: tls.MLDSA65,
			group: tls.X25519MLKEM768, suite: tls.TLS_AES_128_GCM_SHA256,
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			res, err := readHandshake13(t, serveTLS(t, tc.conf), "handshake13.test")
			require.NoError(t, err)
			require.Len(t, res.Certificates, 1)
			assert.Equal(t, tc.publicKey, res.Certificates[0].PublicKeyAlgorithm)
			assert.Equal(t, tc.signature, res.Certificates[0].SignatureAlgorithm)
			assert.Equal(t, uint16(tc.scheme), res.SignatureScheme)
			assert.Equal(t, uint16(tc.group), res.Group)
			assert.Equal(t, tc.suite, res.CipherSuite)
		})
	}

	t.Run("the server name is sent as SNI", func(t *testing.T) {
		var got string
		conf := &tls.Config{GetCertificate: func(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
			got = hello.ServerName
			cert := testCertificate(t, mldsa65)
			return &cert, nil
		}}
		_, err := readHandshake13(t, serveTLS(t, conf), "handshake13.test")
		require.NoError(t, err)
		assert.Equal(t, "handshake13.test", got)
	})

	t.Run("an IP address is not sent as SNI", func(t *testing.T) {
		got := "unset"
		conf := &tls.Config{GetCertificate: func(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
			got = hello.ServerName
			cert := testCertificate(t, mldsa65)
			return &cert, nil
		}}
		_, err := readHandshake13(t, serveTLS(t, conf), "127.0.0.1")
		require.NoError(t, err)
		assert.Equal(t, "", got)
	})

	t.Run("a server without TLS 1.3 is an error", func(t *testing.T) {
		conf := &tls.Config{Certificates: []tls.Certificate{testCertificate(t, p256)}, MaxVersion: tls.VersionTLS12}
		_, err := readHandshake13(t, serveTLS(t, conf), "handshake13.test")
		require.Error(t, err)
	})
}

func TestVerifyCertificateVerify13(t *testing.T) {
	key, err := mldsa.GenerateKey(mldsa.MLDSA65())
	require.NoError(t, err)
	leaf, err := x509.ParseCertificate(testCertificate(t, key).Certificate[0])
	require.NoError(t, err)

	transcriptHash := make([]byte, 32)
	signed := bytes.Repeat([]byte{0x20}, 64)
	signed = append(signed, "TLS 1.3, server CertificateVerify"...)
	signed = append(signed, 0)
	signed = append(signed, transcriptHash...)
	signature, err := key.Sign(rand.Reader, signed, crypto.Hash(0))
	require.NoError(t, err)

	require.NoError(t, verifyCertificateVerify13(leaf, uint16(tls.MLDSA65), signature, transcriptHash))

	t.Run("a signature over another transcript is rejected", func(t *testing.T) {
		other := make([]byte, 32)
		other[0] = 1
		assert.Error(t, verifyCertificateVerify13(leaf, uint16(tls.MLDSA65), signature, other))
	})
	t.Run("a scheme for another parameter set is rejected", func(t *testing.T) {
		assert.Error(t, verifyCertificateVerify13(leaf, uint16(tls.MLDSA87), signature, transcriptHash))
	})
	t.Run("a scheme for another key type is rejected", func(t *testing.T) {
		assert.Error(t, verifyCertificateVerify13(leaf, uint16(tls.ECDSAWithP256AndSHA256), signature, transcriptHash))
	})
	t.Run("a scheme that TLS 1.3 allows only in certificates is rejected", func(t *testing.T) {
		assert.Error(t, verifyCertificateVerify13(leaf, uint16(tls.PKCS1WithSHA256), signature, transcriptHash))
	})
}
