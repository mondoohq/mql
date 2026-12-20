// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package tlsshake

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

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// chainTLS12Server serves TLS 1.2 with a leaf the CA issued, sending the CA
// along so the tester sees a two-certificate chain to check revocation on. The
// leaf names crlURL as its CRL distribution point.
func chainTLS12Server(t *testing.T, ca *testCA, crlURL string) int {
	t.Helper()

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(2),
		Subject:               pkix.Name{CommonName: "localhost"},
		DNSNames:              []string{"localhost"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		CRLDistributionPoints: []string{crlURL},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca.cert, &key.PublicKey, ca.key)
	require.NoError(t, err)

	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{
		Certificates: []tls.Certificate{{Certificate: [][]byte{der, ca.cert.Raw}, PrivateKey: key}},
		MinVersion:   tls.VersionTLS12,
		MaxVersion:   tls.VersionTLS12,
	})
	require.NoError(t, err)
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer conn.Close()
				_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
				_ = conn.(*tls.Conn).Handshake()
			}()
		}
	}()
	return ln.Addr().(*net.TCPAddr).Port
}

// TestSkipRevocationContactsOnlyTheTarget checks that SkipRevocation keeps the
// tester from fetching the CRL the certificate names, and leaves the
// revocation status unknown instead of claiming the certificate is good.
func TestSkipRevocationContactsOnlyTheTarget(t *testing.T) {
	clearCRLCache(t)
	ca := newTestCA(t, "skip-revocation-ca")
	crl := newCRLServer(t)
	crl.serve(ca.crl(t, time.Now()))
	port := chainTLS12Server(t, ca, crl.url)

	skipped := New("tcp", "localhost", "127.0.0.1", port)
	require.NoError(t, skipped.Test(ScanConfig{Versions: []string{"tls1.2"}, SkipRevocation: true}))
	require.NotEmpty(t, skipped.Findings.Certificates, "the probe must still read the chain")
	assert.Zero(t, crl.hits.Load(), "SkipRevocation must not contact the CRL distribution point")
	assert.Empty(t, skipped.Findings.Revocations, "an unchecked certificate has an unknown status, not a good one")

	clearCRLCache(t)
	checked := New("tcp", "localhost", "127.0.0.1", port)
	require.NoError(t, checked.Test(ScanConfig{Versions: []string{"tls1.2"}}))
	assert.NotZero(t, crl.hits.Load(), "by default the tester checks revocation")
	assert.NotEmpty(t, checked.Findings.Revocations)
}
