// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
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

type testCA struct {
	cert *x509.Certificate
	key  *rsa.PrivateKey
	der  []byte
}

// newTestCA issues a CA certificate signed by parent, or self-signed when
// parent is nil.
func newTestCA(t *testing.T, cn string, sigAlg x509.SignatureAlgorithm, notAfter time.Time, parent *testCA) testCA {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(time.Now().UnixNano()),
		Subject:               pkix.Name{CommonName: cn},
		NotBefore:             notAfter.AddDate(-10, 0, 0),
		NotAfter:              notAfter,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
		SignatureAlgorithm:    sigAlg,
	}
	signerCert, signerKey := tmpl, key
	if parent != nil {
		signerCert, signerKey = parent.cert, parent.key
		// Go leaves out the authority key identifier when issuer and subject
		// names match, so set it the way AD CS does for every issued CA.
		tmpl.AuthorityKeyId = parent.cert.SubjectKeyId
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, signerCert, &key.PublicKey, signerKey)
	require.NoError(t, err)
	cert, err := x509.ParseCertificate(der)
	require.NoError(t, err)
	return testCA{cert: cert, key: key, der: der}
}

func TestParseCACertificate(t *testing.T) {
	notAfter := time.Date(2035, 6, 1, 12, 0, 0, 0, time.UTC)

	t.Run("sha256 self-signed root", func(t *testing.T) {
		// Synthetic: self-signed CA certificate as AD CS issues for a root CA.
		root := newTestCA(t, "Contoso Root CA", x509.SHA256WithRSA, notAfter, nil)
		caType, exp := parseCACertificate("root", root.der)
		assert.Equal(t, "Enterprise Root", caType)
		require.NotNil(t, exp)
		assert.Equal(t, notAfter, *exp)
	})

	t.Run("sha1 self-signed root", func(t *testing.T) {
		// Synthetic: sha1RSA was the AD CS default signature algorithm for roots
		// installed on older Windows Server releases; Go refuses to verify it.
		root := newTestCA(t, "Legacy Root CA", x509.SHA1WithRSA, notAfter, nil)
		caType, exp := parseCACertificate("legacy", root.der)
		assert.Equal(t, "Enterprise Root", caType)
		require.NotNil(t, exp)
		assert.Equal(t, notAfter, *exp)
	})

	t.Run("subordinate", func(t *testing.T) {
		// Synthetic: issuing CA signed by a separate root.
		root := newTestCA(t, "Contoso Root CA", x509.SHA256WithRSA, notAfter, nil)
		sub := newTestCA(t, "Contoso Issuing CA", x509.SHA256WithRSA, notAfter.AddDate(-1, 0, 0), &root)
		caType, exp := parseCACertificate("sub", sub.der)
		assert.Equal(t, "Enterprise Subordinate", caType)
		require.NotNil(t, exp)
		assert.Equal(t, notAfter.AddDate(-1, 0, 0), *exp)
	})

	t.Run("same name issued by another key", func(t *testing.T) {
		// Synthetic: a cross-certificate whose issuer name equals its subject but
		// whose authority key identifier names a different key.
		root := newTestCA(t, "Contoso Root CA", x509.SHA256WithRSA, notAfter, nil)
		cross := newTestCA(t, "Contoso Root CA", x509.SHA256WithRSA, notAfter, &root)
		caType, _ := parseCACertificate("cross", cross.der)
		assert.Equal(t, "Enterprise Subordinate", caType)
	})

	t.Run("missing certificate", func(t *testing.T) {
		// Synthetic: enrollment service object without cACertificate.
		caType, exp := parseCACertificate("missing", nil)
		assert.Equal(t, "Enterprise", caType)
		assert.Nil(t, exp)
	})

	t.Run("unparseable certificate", func(t *testing.T) {
		// Synthetic: cACertificate bytes that are not a DER certificate.
		caType, exp := parseCACertificate("garbage", []byte{0x30, 0x03, 0x01, 0x02})
		assert.Equal(t, "Enterprise", caType)
		assert.Nil(t, exp)
	})
}
