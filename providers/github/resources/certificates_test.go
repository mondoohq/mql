// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/pem"
	"math/big"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// testCertificate issues a self-signed ECDSA P-256 certificate.
func testCertificate(t *testing.T, cn string) (*x509.Certificate, *ecdsa.PrivateKey) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano()),
		Subject:      pkix.Name{CommonName: cn},
		NotBefore:    time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC),
		NotAfter:     time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC),
		KeyUsage:     x509.KeyUsageDigitalSignature,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	require.NoError(t, err)
	cert, err := x509.ParseCertificate(der)
	require.NoError(t, err)
	return cert, key
}

// pemCommonNames parses a PEM bundle and returns each certificate's CN.
func pemCommonNames(t *testing.T, bundle string) []string {
	t.Helper()
	var names []string
	data := []byte(bundle)
	for {
		var block *pem.Block
		block, data = pem.Decode(data)
		if block == nil {
			break
		}
		require.Equal(t, "CERTIFICATE", block.Type)
		cert, err := x509.ParseCertificate(block.Bytes)
		require.NoError(t, err)
		names = append(names, cert.Subject.CommonName)
	}
	return names
}

// Synthetic: certificates are encoded in order, empty DER entries skipped.
func TestDerToPEM(t *testing.T) {
	a, _ := testCertificate(t, "a")
	b, _ := testCertificate(t, "b")
	assert.Equal(t, []string{"a", "b"}, pemCommonNames(t, derToPEM(a.Raw, nil, b.Raw)))
	assert.Empty(t, derToPEM())
}

// Synthetic: the IdP certificate GitHub returns may or may not carry PEM
// armor; no SAML-enabled organization was available to measure it.
func TestCertificatePEM(t *testing.T) {
	cert, _ := testCertificate(t, "idp")
	armored := derToPEM(cert.Raw)

	assert.Equal(t, strings.TrimSpace(armored), certificatePEM("\n"+armored+"\n"), "PEM passes through")

	bare := base64.StdEncoding.EncodeToString(cert.Raw)
	assert.Equal(t, []string{"idp"}, pemCommonNames(t, certificatePEM(bare)), "bare base64 DER is wrapped")

	var wrapped strings.Builder
	for i := 0; i < len(bare); i += 64 {
		wrapped.WriteString(bare[i:min(i+64, len(bare))])
		wrapped.WriteString("\r\n")
	}
	assert.Equal(t, []string{"idp"}, pemCommonNames(t, certificatePEM(wrapped.String())), "line-wrapped base64 is wrapped")

	assert.Equal(t, "", certificatePEM("  \n"))
	assert.Equal(t, "not a certificate!", certificatePEM("not a certificate!"), "garbage is left for the parser to reject")
}
