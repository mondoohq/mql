// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func certificateRequestDER(t *testing.T, key crypto.Signer) []byte {
	t.Helper()
	der, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{
		Subject: pkix.Name{CommonName: "system:node:worker", Organization: []string{"system:nodes"}},
	}, key)
	require.NoError(t, err)
	return der
}

func certificateRequestPEM(t *testing.T, key crypto.Signer) []byte {
	t.Helper()
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: certificateRequestDER(t, key)})
}

func TestParseCertificateRequestKey(t *testing.T) {
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	p256, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	p384, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	require.NoError(t, err)
	_, edKey, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)

	t.Run("key and signature algorithms", func(t *testing.T) {
		// Synthetic: requests generated here. ECDSA P-256 is what the kubelet
		// requests for its client and serving certificates.
		cases := []struct {
			name      string
			key       crypto.Signer
			algorithm string
			bits      int64
			signature string
		}{
			{"rsa", rsaKey, "RSA", 2048, "SHA256-RSA"},
			{"p256", p256, "ECDSA", 256, "ECDSA-SHA256"},
			{"p384", p384, "ECDSA", 384, "ECDSA-SHA384"},
			{"ed25519", edKey, "Ed25519", 256, "Ed25519"},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				key, ok := parseCertificateRequestKey(certificateRequestPEM(t, tc.key))
				require.True(t, ok)
				assert.Equal(t, tc.algorithm, key.publicKey.Algorithm)
				assert.Equal(t, tc.bits, key.publicKey.Bits)
				assert.Equal(t, tc.signature, key.signatureAlgorithm)
			})
		}
	})

	t.Run("signature algorithm crypto/x509 does not know", func(t *testing.T) {
		// Synthetic: an Ed25519 request whose outer signatureAlgorithm OID is
		// rewritten to Ed448 (1.3.101.113), which crypto/x509 does not
		// recognize. The name comes from the OID of the outer
		// signatureAlgorithm, not from the request's key.
		der := certificateRequestDER(t, edKey)
		ed25519OID := []byte{0x06, 0x03, 0x2b, 0x65, 0x70}
		i := bytes.LastIndex(der, ed25519OID)
		require.Positive(t, i)
		der[i+4] = 0x71
		key, ok := parseCertificateRequestKey(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der}))
		require.True(t, ok)
		assert.Equal(t, "Ed448", key.signatureAlgorithm)
		assert.Equal(t, "Ed25519", key.publicKey.Algorithm)
	})

	t.Run("older label and leading blocks", func(t *testing.T) {
		// Synthetic: a NEW CERTIFICATE REQUEST label after an unrelated block.
		raw := append(pem.EncodeToMemory(&pem.Block{Type: "EC PARAMETERS", Bytes: []byte{0x06, 0x08}}),
			pem.EncodeToMemory(&pem.Block{Type: "NEW CERTIFICATE REQUEST", Bytes: certificateRequestDER(t, p256)})...)
		key, ok := parseCertificateRequestKey(raw)
		require.True(t, ok)
		assert.Equal(t, "ECDSA", key.publicKey.Algorithm)
	})

	t.Run("no request", func(t *testing.T) {
		// Synthetic: empty, not PEM, and a request block that does not parse.
		for _, raw := range [][]byte{
			nil,
			[]byte("not pem"),
			pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: []byte("garbage")}),
		} {
			_, ok := parseCertificateRequestKey(raw)
			assert.False(t, ok)
		}
	})
}
