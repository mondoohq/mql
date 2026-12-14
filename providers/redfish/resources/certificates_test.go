// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"encoding/pem"
	"os"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// pemBlocks returns the DER bytes of every CERTIFICATE block in data.
func pemBlocks(t *testing.T, data []byte) [][]byte {
	t.Helper()
	res := [][]byte{}
	for {
		var block *pem.Block
		block, data = pem.Decode(data)
		if block == nil {
			return res
		}
		require.Equal(t, "CERTIFICATE", block.Type)
		res = append(res, block.Bytes)
	}
}

// Synthetic: testdata/chain.pem holds an RSA leaf signed by a P-384 CA, made
// with `openssl req` and `openssl x509 -req`; testdata/chain.p7b.pem is the
// same chain made into a certs-only bundle by `openssl crl2pkcs7 -nocrl`,
// the PKCS7 CertificateType that Redfish defines. No controller at hand
// returned a chain or a PKCS #7 body.
func TestCertificateBundlePEM(t *testing.T) {
	chain, err := os.ReadFile("testdata/chain.pem")
	require.NoError(t, err)
	p7, err := os.ReadFile("testdata/chain.p7b.pem")
	require.NoError(t, err)
	want := pemBlocks(t, chain)
	require.Len(t, want, 2)

	t.Run("empty body yields no bundle", func(t *testing.T) {
		got, err := certificateBundlePEM("  \n")
		require.NoError(t, err)
		assert.Empty(t, got)
	})

	t.Run("single PEM certificate", func(t *testing.T) {
		single := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: want[0]}))
		got, err := certificateBundlePEM(single)
		require.NoError(t, err)
		assert.Equal(t, want[:1], pemBlocks(t, []byte(got)))
	})

	t.Run("PEM chain keeps every certificate in order", func(t *testing.T) {
		got, err := certificateBundlePEM(string(chain))
		require.NoError(t, err)
		assert.Equal(t, want, pemBlocks(t, []byte(got)))
	})

	t.Run("PKCS7 bundle is unpacked leaf first", func(t *testing.T) {
		got, err := certificateBundlePEM(string(p7))
		require.NoError(t, err)
		assert.Equal(t, want, pemBlocks(t, []byte(got)))
	})

	t.Run("blocks of other types are ignored", func(t *testing.T) {
		body := "-----BEGIN PUBLIC KEY-----\nAAAA\n-----END PUBLIC KEY-----\n" + string(chain)
		got, err := certificateBundlePEM(body)
		require.NoError(t, err)
		assert.Equal(t, want, pemBlocks(t, []byte(got)))
	})

	t.Run("a certificate block the X.509 parser rejects is passed on", func(t *testing.T) {
		// The network provider skips and counts it, so the valid certificate
		// after it still reaches the audit.
		bad := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: []byte{0x30, 0x03, 0x02, 0x01, 0x01}}))
		got, err := certificateBundlePEM(bad + string(chain))
		require.NoError(t, err)
		assert.Len(t, pemBlocks(t, []byte(got)), 3)
	})

	t.Run("body without PEM certificate is an error", func(t *testing.T) {
		_, err := certificateBundlePEM("not a certificate")
		assert.Error(t, err)
		_, err = certificateBundlePEM("-----BEGIN PUBLIC KEY-----\nAAAA\n-----END PUBLIC KEY-----\n")
		assert.Error(t, err)
	})

	t.Run("truncated PKCS7 bundle is an error", func(t *testing.T) {
		block, _ := pem.Decode(p7)
		require.NotNil(t, block)
		truncated := string(pem.EncodeToMemory(&pem.Block{Type: "PKCS7", Bytes: block.Bytes[:len(block.Bytes)/2]}))
		_, err := certificateBundlePEM(truncated)
		assert.Error(t, err)
	})
}

// Synthetic: a PKCS7 block whose content type is not SignedData.
func TestPKCS7CertificateBlocksRejectsOtherContent(t *testing.T) {
	// ContentInfo { contentType data (1.2.840.113549.1.7.1) }
	der := []byte{0x30, 0x0b, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x07, 0x01}
	_, err := pkcs7CertificateBlocks(der)
	assert.Error(t, err)
}
