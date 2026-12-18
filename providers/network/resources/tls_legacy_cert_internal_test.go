// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"math/big"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/providers/network/resources/tlsshake"
)

// testLeafCert returns a parsed, self-signed ECDSA leaf certificate. ECDSA
// keeps it buildable on Go 1.27, which removed RSA key exchange from crypto/tls
// but still generates and parses certificates.
func testLeafCert(t *testing.T, cn string) *x509.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: cn},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	require.NoError(t, err)
	cert, err := x509.ParseCertificate(der)
	require.NoError(t, err)
	return cert
}

func TestCertificatesWithFallback(t *testing.T) {
	// Synthetic: self-signed certificates and a stand-in dial error exercise the
	// fallback decision directly; no live endpoint is involved (an RSA-kex-only
	// server cannot be stood up on Go 1.27, which removed RSA key exchange from
	// the TLS server too).
	live := testLeafCert(t, "live.example")
	probed := testLeafCert(t, "probed.example")
	nonSni := testLeafCert(t, "nonsni.example")
	// The shape of error tls.DialWithDialer returns against an endpoint that
	// offers only RSA key exchange on Go 1.27.
	dialErr := errors.New("tls: no cipher suite supported by both client and server")

	t.Run("live handshake succeeds: reports the dialed chain", func(t *testing.T) {
		tester := &tlsshake.Tester{}
		tester.Findings.Certificates = []*x509.Certificate{probed}
		certs, err := certificatesWithFallback([]*x509.Certificate{live}, nil, tester)
		require.NoError(t, err)
		assert.Equal(t, []*x509.Certificate{live}, certs,
			"the live chain is preferred even when the tester probed one too")
	})

	t.Run("dial fails: falls back to the tester chain", func(t *testing.T) {
		tester := &tlsshake.Tester{}
		tester.Findings.Certificates = []*x509.Certificate{probed}
		certs, err := certificatesWithFallback(nil, dialErr, tester)
		require.NoError(t, err)
		assert.Equal(t, []*x509.Certificate{probed}, certs)
	})

	t.Run("dial fails, only non-SNI chain probed: falls back to it", func(t *testing.T) {
		tester := &tlsshake.Tester{}
		tester.Findings.NonSNIcertificates = []*x509.Certificate{nonSni}
		certs, err := certificatesWithFallback(nil, dialErr, tester)
		require.NoError(t, err)
		assert.Equal(t, []*x509.Certificate{nonSni}, certs)
	})

	t.Run("dial fails and tester has no certificates: keeps the dial error", func(t *testing.T) {
		certs, err := certificatesWithFallback(nil, dialErr, &tlsshake.Tester{})
		assert.Nil(t, certs)
		assert.Equal(t, dialErr, err)
	})

	t.Run("dial fails and no tester: keeps the dial error", func(t *testing.T) {
		certs, err := certificatesWithFallback(nil, dialErr, nil)
		assert.Nil(t, certs)
		assert.Equal(t, dialErr, err)
	})
}
