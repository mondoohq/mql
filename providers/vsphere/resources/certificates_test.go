// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"crypto/dsa" //nolint:staticcheck // DSA keys are only measured, never used
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// selfSignedCert issues a certificate for pub, signed by priv, and parses it
// back so the public key fields are what crypto/x509 decodes from the DER.
func selfSignedCert(t *testing.T, pub, priv any) *x509.Certificate {
	t.Helper()
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "vcenter.example.com"},
		NotBefore:    time.Unix(0, 0),
		NotAfter:     time.Unix(1<<31, 0),
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, pub, priv)
	require.NoError(t, err)
	cert, err := x509.ParseCertificate(der)
	require.NoError(t, err)
	return cert
}

// Synthetic: certificates generated locally for each key type; no vCenter
// was available to read real ones from.
func TestCertPublicKey(t *testing.T) {
	rsaKey, err := rsa.GenerateKey(rand.Reader, 3072)
	require.NoError(t, err)
	p256, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	p384, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	require.NoError(t, err)
	edPub, edPriv, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	mlKey, err := mldsa.GenerateKey(mldsa.MLDSA65())
	require.NoError(t, err)

	tests := []struct {
		name string
		cert *x509.Certificate
		algo string
		bits int64
	}{
		{"RSA 3072", selfSignedCert(t, &rsaKey.PublicKey, rsaKey), "RSA", 3072},
		{"ECDSA P-256", selfSignedCert(t, &p256.PublicKey, p256), "ECDSA", 256},
		{"ECDSA P-384", selfSignedCert(t, &p384.PublicKey, p384), "ECDSA", 384},
		{"Ed25519", selfSignedCert(t, edPub, edPriv), "Ed25519", 256},
		{"ML-DSA-65", selfSignedCert(t, mlKey.Public(), mlKey), "ML-DSA", 15616},
		// crypto/x509 cannot issue a DSA certificate, so this one is built
		// directly with the fields a parsed DSA certificate carries.
		{"DSA 2048", &x509.Certificate{
			PublicKeyAlgorithm: x509.DSA,
			PublicKey:          &dsa.PublicKey{Parameters: dsa.Parameters{P: new(big.Int).Lsh(big.NewInt(1), 2047)}},
		}, "DSA", 2048},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			algo := certPublicKeyAlgorithm(tc.cert)
			require.NotNil(t, algo)
			assert.Equal(t, tc.algo, *algo)
			bits := certPublicKeyBits(tc.cert)
			require.NotNil(t, bits)
			assert.Equal(t, tc.bits, *bits)
		})
	}

	t.Run("unrecognized key is null", func(t *testing.T) {
		// What crypto/x509 leaves behind for a key algorithm it does not know.
		cert := &x509.Certificate{PublicKeyAlgorithm: x509.UnknownPublicKeyAlgorithm}
		assert.Nil(t, certPublicKeyAlgorithm(cert))
		assert.Nil(t, certPublicKeyBits(cert))
	})
}
