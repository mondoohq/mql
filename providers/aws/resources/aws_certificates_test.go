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

// testCertificateDER returns a freshly generated self-signed certificate.
func testCertificateDER(t *testing.T, cn string) []byte {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	tpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: cn},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &key.PublicKey, key)
	require.NoError(t, err)
	return der
}

// pemCommonNames parses every CERTIFICATE block of a PEM bundle and returns
// the subject common names in order.
func pemCommonNames(t *testing.T, bundle string) []string {
	t.Helper()
	names := []string{}
	rest := []byte(bundle)
	for {
		var block *pem.Block
		block, rest = pem.Decode(rest)
		if block == nil {
			break
		}
		cert, err := x509.ParseCertificate(block.Bytes)
		require.NoError(t, err)
		names = append(names, cert.Subject.CommonName)
	}
	return names
}

func TestCertificatePEM(t *testing.T) {
	first := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: testCertificateDER(t, "first")}))
	second := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: testCertificateDER(t, "second")}))
	der := testCertificateDER(t, "der")

	t.Run("empty data", func(t *testing.T) {
		got, err := certificatePEM("  \n")
		require.NoError(t, err)
		assert.Equal(t, "", got)
	})

	t.Run("PEM bundle is passed through", func(t *testing.T) {
		// Synthetic: the PEM text Private CA, KMS, CloudHSM and IoT Core return.
		got, err := certificatePEM(first + second)
		require.NoError(t, err)
		assert.Equal(t, []string{"first", "second"}, pemCommonNames(t, got))
	})

	t.Run("base64 of a PEM bundle", func(t *testing.T) {
		// Synthetic: the shape of the EKS certificateAuthority data, which
		// holds two certificates during a CA rotation; no cluster was measured.
		got, err := certificatePEM(base64.StdEncoding.EncodeToString([]byte(first + second)))
		require.NoError(t, err)
		assert.Equal(t, []string{"first", "second"}, pemCommonNames(t, got))
	})

	t.Run("base64 DER wrapped across lines", func(t *testing.T) {
		// Synthetic: the shape of a SAML metadata X509Certificate element and
		// of the Cognito signing certificate.
		b64 := base64.StdEncoding.EncodeToString(der)
		wrapped := "\n  " + b64[:40] + "\n  " + b64[40:] + "\n"
		got, err := certificatePEM(wrapped)
		require.NoError(t, err)
		assert.True(t, strings.HasPrefix(got, "-----BEGIN CERTIFICATE-----"))
		assert.Equal(t, []string{"der"}, pemCommonNames(t, got))
	})

	t.Run("neither PEM nor base64", func(t *testing.T) {
		// Synthetic: malformed input.
		_, err := certificatePEM("not a certificate!")
		assert.Error(t, err)
	})
}
