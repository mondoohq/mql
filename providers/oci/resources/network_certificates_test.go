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

func testCertDER(t *testing.T, cn string) []byte {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: cn},
		NotBefore:    time.Unix(0, 0),
		NotAfter:     time.Unix(0, 0).Add(time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	require.NoError(t, err)
	return der
}

// parsedCNs decodes every PEM block and returns the common names, failing on a
// block that is not a certificate.
func parsedCNs(t *testing.T, bundle string) []string {
	t.Helper()
	var cns []string
	rest := []byte(bundle)
	for {
		var block *pem.Block
		block, rest = pem.Decode(rest)
		if block == nil {
			break
		}
		cert, err := x509.ParseCertificate(block.Bytes)
		require.NoError(t, err)
		cns = append(cns, cert.Subject.CommonName)
	}
	return cns
}

func TestOciCertificatePEM(t *testing.T) {
	der := testCertDER(t, "leaf")
	armored := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
	b64 := base64.StdEncoding.EncodeToString(der)

	t.Run("PEM is passed through", func(t *testing.T) {
		// Synthetic: the Certificates and API Gateway services return PEM.
		got, ok := ociCertificatePEM("\n" + armored + "\n")
		require.True(t, ok)
		assert.Equal(t, strings.TrimSpace(armored), got)
	})

	t.Run("bare base64 DER is armored", func(t *testing.T) {
		// Synthetic: identity domains return certificates as base64 DER with no armor.
		got, ok := ociCertificatePEM(b64)
		require.True(t, ok)
		assert.Equal(t, []string{"leaf"}, parsedCNs(t, got))
	})

	t.Run("base64 wrapped across lines is armored", func(t *testing.T) {
		// Synthetic: the same value folded at 64 columns, as metadata imports carry it.
		var folded strings.Builder
		for i := 0; i < len(b64); i += 64 {
			folded.WriteString(b64[i:min(i+64, len(b64))])
			folded.WriteString("\r\n")
		}
		got, ok := ociCertificatePEM(folded.String())
		require.True(t, ok)
		assert.Equal(t, []string{"leaf"}, parsedCNs(t, got))
	})

	t.Run("unpadded base64 is armored", func(t *testing.T) {
		// Synthetic: base64 with the padding stripped.
		got, ok := ociCertificatePEM(strings.TrimRight(b64, "="))
		require.True(t, ok)
		assert.Equal(t, []string{"leaf"}, parsedCNs(t, got))
	})

	t.Run("empty and garbage are rejected", func(t *testing.T) {
		// Synthetic: no certificate set, and a value that is not base64.
		for _, raw := range []string{"", "   \n", "not a certificate!"} {
			_, ok := ociCertificatePEM(raw)
			assert.False(t, ok, raw)
		}
	})
}

func TestOciCertificateBundle(t *testing.T) {
	// Synthetic: a leaf in PEM, a bad value and an intermediate in base64.
	leaf := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: testCertDER(t, "leaf")}))
	intermediate := base64.StdEncoding.EncodeToString(testCertDER(t, "intermediate"))

	bundle := ociCertificateBundle(leaf, "", "%%%", intermediate)
	assert.Equal(t, []string{"leaf", "intermediate"}, parsedCNs(t, bundle))

	assert.Empty(t, ociCertificateBundle("", "  "))
}

func TestOciCertificateBundleKeepsRepeatedCertificateOnce(t *testing.T) {
	// Measured: OCI Certificates, a root CA (RSA 2048) in the test tenancy, 2026-12-09.
	// GetCertificateAuthorityBundle returned the root as certificatePem and again
	// as the only entry of certChainPem. The certificate here is synthetic.
	root := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: testCertDER(t, "root")}))
	assert.Equal(t, []string{"root"}, parsedCNs(t, ociCertificateBundle(root, root)))

	// Synthetic: a leaf whose chain is intermediate plus root keeps all three,
	// in order.
	leaf := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: testCertDER(t, "leaf")}))
	intermediate := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: testCertDER(t, "intermediate")}))
	assert.Equal(t, []string{"leaf", "intermediate", "root"},
		parsedCNs(t, ociCertificateBundle(leaf, intermediate+root)))
}

func TestOciStateHasContent(t *testing.T) {
	for _, state := range []string{"ACTIVE", "UPDATING", "DELETING", "PENDING_DELETION", "SCHEDULING_DELETION"} {
		assert.True(t, ociStateHasContent(state), state)
	}
	for _, state := range []string{"CREATING", "FAILED", "DELETED"} {
		assert.False(t, ociStateHasContent(state), state)
	}
}
