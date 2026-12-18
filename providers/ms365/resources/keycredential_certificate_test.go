// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha1" //nolint:gosec // certificate thumbprints are SHA-1
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"math/big"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/microsoftgraph/msgraph-sdk-go/models"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// testCertDER builds a self-signed ECDSA P-256 certificate.
func testCertDER(t *testing.T, cn string) []byte {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(42),
		Subject:      pkix.Name{CommonName: cn},
		NotBefore:    time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC),
		NotAfter:     time.Date(2027, 12, 1, 0, 0, 0, 0, time.UTC),
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	require.NoError(t, err)
	return der
}

func testKeyCredential(keyID string, key []byte) models.KeyCredentialable {
	c := models.NewKeyCredential()
	if keyID != "" {
		id := uuid.MustParse(keyID)
		c.SetKeyId(&id)
	}
	c.SetKey(key)
	return c
}

func parsePemCN(t *testing.T, s string) string {
	t.Helper()
	block, rest := pem.Decode([]byte(s))
	require.NotNil(t, block)
	assert.Equal(t, "CERTIFICATE", block.Type)
	assert.Empty(t, rest)
	cert, err := x509.ParseCertificate(block.Bytes)
	require.NoError(t, err)
	return cert.Subject.CommonName
}

func TestCertificatePem(t *testing.T) {
	der := testCertDER(t, "mqlv-test")

	t.Run("DER certificate", func(t *testing.T) {
		// Synthetic: Graph returns the DER bytes of an uploaded certificate
		// (shape seen on the test tenant); the certificate itself is generated.
		got, err := certificatePem(der)
		require.NoError(t, err)
		assert.Equal(t, "mqlv-test", parsePemCN(t, got))
	})

	t.Run("PEM text", func(t *testing.T) {
		// Synthetic: a credential uploaded as PEM text; no target showed this.
		in := append([]byte("\n"), pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})...)
		got, err := certificatePem(in)
		require.NoError(t, err)
		assert.Equal(t, "mqlv-test", parsePemCN(t, got))
	})

	t.Run("PEM block that is not a certificate", func(t *testing.T) {
		// Synthetic: a public key uploaded in place of a certificate; no target showed this.
		in := pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: []byte{1, 2, 3}})
		_, err := certificatePem(in)
		assert.Error(t, err)
	})

	t.Run("garbage", func(t *testing.T) {
		// Synthetic: key data that is not a certificate; no target showed this.
		_, err := certificatePem([]byte("not a certificate"))
		assert.Error(t, err)
	})

	t.Run("truncated DER", func(t *testing.T) {
		// Synthetic: DER cut short; no target showed this.
		_, err := certificatePem(der[:len(der)/2])
		assert.Error(t, err)
	})
}

func TestKeysByKeyID(t *testing.T) {
	// Synthetic: key ids are GUIDs Graph returns in lower case; matching must
	// not depend on case. Credentials without key data or key id are skipped.
	creds := []models.KeyCredentialable{
		testKeyCredential("3F2504E0-4F89-11D3-9A0C-0305E82C3301", []byte{1}),
		testKeyCredential("6ba7b810-9dad-11d1-80b4-00c04fd430c8", nil),
		testKeyCredential("", []byte{2}),
		nil,
	}
	got := keysByKeyID(creds)
	assert.Equal(t, map[string][]byte{
		"3f2504e0-4f89-11d3-9a0c-0305e82c3301": {1},
	}, got)
}

func TestKeyCredentialKeys(t *testing.T) {
	t.Run("one fetch shared by all credentials", func(t *testing.T) {
		// Synthetic: two credentials on one parent.
		calls := 0
		k := newKeyCredentialKeys(func(ctx context.Context) ([]models.KeyCredentialable, error) {
			calls++
			return []models.KeyCredentialable{
				testKeyCredential("3f2504e0-4f89-11d3-9a0c-0305e82c3301", []byte{1}),
				testKeyCredential("6ba7b810-9dad-11d1-80b4-00c04fd430c8", []byte{2}),
			}, nil
		})
		a, err := k.key("3F2504E0-4F89-11D3-9A0C-0305E82C3301")
		require.NoError(t, err)
		assert.Equal(t, []byte{1}, a)
		b, err := k.key("6ba7b810-9dad-11d1-80b4-00c04fd430c8")
		require.NoError(t, err)
		assert.Equal(t, []byte{2}, b)
		missing, err := k.key("00000000-0000-0000-0000-000000000000")
		require.NoError(t, err)
		assert.Nil(t, missing)
		assert.Equal(t, 1, calls)
	})

	t.Run("a failed fetch is retried", func(t *testing.T) {
		// Synthetic: a refused or failed read is returned, not cached.
		calls := 0
		k := newKeyCredentialKeys(func(ctx context.Context) ([]models.KeyCredentialable, error) {
			calls++
			if calls == 1 {
				return nil, errors.New("boom")
			}
			return []models.KeyCredentialable{
				testKeyCredential("3f2504e0-4f89-11d3-9a0c-0305e82c3301", []byte{1}),
			}, nil
		})
		_, err := k.key("3f2504e0-4f89-11d3-9a0c-0305e82c3301")
		assert.Error(t, err)
		got, err := k.key("3f2504e0-4f89-11d3-9a0c-0305e82c3301")
		require.NoError(t, err)
		assert.Equal(t, []byte{1}, got)
		assert.Equal(t, 2, calls)
	})
}

func TestBase64CertificateBytes(t *testing.T) {
	der := testCertDER(t, "mqlv-signing")
	b64 := base64.StdEncoding.EncodeToString(der)

	t.Run("base64 DER", func(t *testing.T) {
		// Synthetic: Graph returns token-signing certificates as base64 DER
		// without line breaks; the certificate itself is generated.
		got, err := base64CertificateBytes(b64)
		require.NoError(t, err)
		pemText, err := certificatePem(got)
		require.NoError(t, err)
		assert.Equal(t, "mqlv-signing", parsePemCN(t, pemText))
	})

	t.Run("base64 with line breaks", func(t *testing.T) {
		// Synthetic: a certificate pasted from an AD FS export, wrapped at 64
		// characters; no target showed this.
		wrapped := "\n" + b64[:64] + "\r\n" + b64[64:] + "\n"
		got, err := base64CertificateBytes(wrapped)
		require.NoError(t, err)
		assert.Equal(t, der, got)
	})

	t.Run("PEM text", func(t *testing.T) {
		// Synthetic: a certificate stored as PEM text; no target showed this.
		in := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
		got, err := base64CertificateBytes(in)
		require.NoError(t, err)
		pemText, err := certificatePem(got)
		require.NoError(t, err)
		assert.Equal(t, "mqlv-signing", parsePemCN(t, pemText))
	})

	t.Run("empty", func(t *testing.T) {
		// Synthetic: no signing certificate configured.
		got, err := base64CertificateBytes("  ")
		require.NoError(t, err)
		assert.Nil(t, got)
	})

	t.Run("not base64", func(t *testing.T) {
		// Synthetic: a value that is not base64; no target showed this.
		_, err := base64CertificateBytes("not*base64")
		assert.Error(t, err)
	})
}

func TestCertificateSHA1Thumbprint(t *testing.T) {
	// Synthetic: a generated certificate. The expected value is the SHA-1 of
	// its DER encoding, which is what `openssl x509 -fingerprint -sha1` prints.
	der := testCertDER(t, "thumbprint")
	sum := sha1.Sum(der) //nolint:gosec // certificate thumbprints are SHA-1
	want := strings.ToUpper(hex.EncodeToString(sum[:]))

	assert.Equal(t, want, certificateSHA1Thumbprint(der))
	// Synthetic: a credential uploaded as PEM text has the same thumbprint.
	pemText := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	assert.Equal(t, want, certificateSHA1Thumbprint(pemText))
	// Synthetic: no data and data that is no certificate have no thumbprint.
	assert.Empty(t, certificateSHA1Thumbprint(nil))
	assert.Empty(t, certificateSHA1Thumbprint([]byte("not a certificate")))
}
