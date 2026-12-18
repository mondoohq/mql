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

func testCertificateDER(t *testing.T) []byte {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "idp.example.com"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	require.NoError(t, err)
	return der
}

// parsePemCertificate reads the single certificate out of a PEM string.
func parsePemCertificate(t *testing.T, data string) *x509.Certificate {
	t.Helper()
	block, rest := pem.Decode([]byte(data))
	require.NotNil(t, block, "no PEM block in %q", data)
	assert.Empty(t, strings.TrimSpace(string(rest)))
	assert.Equal(t, "CERTIFICATE", block.Type)
	cert, err := x509.ParseCertificate(block.Bytes)
	require.NoError(t, err)
	return cert
}

func TestCertificatePem(t *testing.T) {
	der := testCertificateDER(t)
	body := base64.StdEncoding.EncodeToString(der)
	armored := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))

	t.Run("base64 body without armor", func(t *testing.T) {
		// Synthetic: the shape Snowflake's DESCRIBE SECURITY INTEGRATION
		// documents for SAML2_X509_CERT and SAML2_SNOWFLAKE_X509_CERT (one line,
		// no BEGIN and END lines); no live account was read for this case.
		out, ok := certificatePem(body)
		require.True(t, ok)
		assert.Equal(t, "idp.example.com", parsePemCertificate(t, out).Subject.CommonName)
	})

	t.Run("base64 body wrapped across lines", func(t *testing.T) {
		// Synthetic: a body copied from a PEM file keeps its 64-column line
		// breaks and indentation; no target showed this.
		var wrapped strings.Builder
		for i := 0; i < len(body); i += 64 {
			end := min(i+64, len(body))
			wrapped.WriteString("\n    " + body[i:end])
		}
		out, ok := certificatePem(wrapped.String() + "\n")
		require.True(t, ok)
		assert.Equal(t, der, parsePemCertificate(t, out).Raw)
	})

	t.Run("base64 body without padding", func(t *testing.T) {
		// Synthetic: trailing padding dropped; no target showed this.
		out, ok := certificatePem(strings.TrimRight(body, "="))
		require.True(t, ok)
		assert.Equal(t, der, parsePemCertificate(t, out).Raw)
	})

	t.Run("PEM passes through", func(t *testing.T) {
		// Synthetic: a certificate set with its PEM armor still on; no target
		// showed this.
		out, ok := certificatePem("  " + armored + "\n")
		require.True(t, ok)
		assert.Equal(t, strings.TrimSpace(armored), out)
	})

	t.Run("empty", func(t *testing.T) {
		out, ok := certificatePem(" \n ")
		assert.True(t, ok)
		assert.Empty(t, out)
	})

	t.Run("not base64", func(t *testing.T) {
		// Synthetic: damaged value; it must be reported as unreadable, not
		// wrapped into a PEM block the parser then rejects without a trace.
		out, ok := certificatePem("not a certificate!")
		assert.False(t, ok)
		assert.Empty(t, out)
	})
}
