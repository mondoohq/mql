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
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// testCertificateDER is a self-signed certificate generated for the test.
func testCertificateDER(t *testing.T) []byte {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "test-ca"},
		NotBefore:    time.Unix(0, 0),
		NotAfter:     time.Unix(0, 0).Add(time.Hour),
		IsCA:         true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	require.NoError(t, err)
	return der
}

func TestCertificatePEMFromBase64(t *testing.T) {
	der := testCertificateDER(t)
	pemDoc := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})

	// Synthetic: base64 of a PEM document, the form IBM Cloud Databases
	// documents; no target showed this.
	assert.Equal(t, string(pemDoc), certificatePEMFromBase64(base64.StdEncoding.EncodeToString(pemDoc)))

	// Synthetic: base64 of a bare DER certificate is wrapped in PEM.
	got := certificatePEMFromBase64(" " + base64.StdEncoding.EncodeToString(der) + "\n")
	block, rest := pem.Decode([]byte(got))
	require.NotNil(t, block)
	assert.Equal(t, "CERTIFICATE", block.Type)
	assert.Equal(t, der, block.Bytes)
	assert.Empty(t, rest)

	// Synthetic: absent and malformed values.
	assert.Equal(t, "", certificatePEMFromBase64(""))
	assert.Equal(t, "", certificatePEMFromBase64("not base64!"))
}
