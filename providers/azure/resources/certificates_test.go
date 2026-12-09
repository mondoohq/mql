// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/pem"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Fingerprints printed by `openssl x509 -noout -fingerprint -sha256` for the
// two certificates the openssl fixtures were built from.
const (
	opensslLeafSHA256 = "d8a1fe33660b7edcd95e1eea41bc6c7f597dd231250990326bee1044b71ba7a2"
	opensslRootSHA256 = "aa3ceade75171856c900d6e5917fdfc1997a7b3438f0a713fcd17ab158732ebd"
)

func readCertFixture(t *testing.T, name string) string {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("testdata", "certificates", name))
	require.NoError(t, err)
	return string(data)
}

// pemFingerprints parses PEM output and returns the SHA-256 fingerprint of
// each certificate, in order.
func pemFingerprints(t *testing.T, data string) []string {
	t.Helper()
	res := []string{}
	rest := []byte(data)
	for {
		var block *pem.Block
		block, rest = pem.Decode(rest)
		if block == nil {
			break
		}
		require.Equal(t, "CERTIFICATE", block.Type)
		_, err := x509.ParseCertificate(block.Bytes)
		require.NoError(t, err)
		sum := sha256.Sum256(block.Bytes)
		res = append(res, hex.EncodeToString(sum[:]))
	}
	require.Empty(t, strings.TrimSpace(string(rest)))
	return res
}

func TestDecodeAzureCertificateData(t *testing.T) {
	leaf := opensslLeafSHA256
	root := opensslRootSHA256

	t.Run("application gateway sslCertificate publicCertData", func(t *testing.T) {
		// Measured: Standard_v2 application gateway in eastus, 2026-12-03, with an
		// HTTPS listener whose PFX held the leaf and the root. publicCertData as
		// `az network application-gateway show` returned it: base64 of a DER
		// PKCS #7 bundle, unwrapped, leaf first.
		out, err := decodeAzureCertificateData(readCertFixture(t, "appgw-sslcert-publiccertdata.b64"))
		require.NoError(t, err)
		assert.Equal(t, []string{leaf, root}, pemFingerprints(t, out))
	})

	t.Run("application gateway trustedRootCertificate data", func(t *testing.T) {
		// Measured: same gateway, trusted root uploaded with
		// `az network application-gateway root-cert create --cert-file ca.pem`.
		// Azure returns base64 of the PEM text; trusted client certificates
		// uploaded the same way returned the identical data.
		out, err := decodeAzureCertificateData(readCertFixture(t, "appgw-trustedroot-data.b64"))
		require.NoError(t, err)
		assert.Equal(t, []string{root}, pemFingerprints(t, out))
	})

	t.Run("IoT Hub CA certificate content", func(t *testing.T) {
		// Measured: F1 IoT hub in eastus, 2026-12-09. `az iot hub certificate
		// list` returned the CA uploaded as PEM as bare base64 DER. The
		// fingerprint is `openssl x509 -outform DER | openssl dgst -sha256` of the
		// uploaded PEM.
		out, err := decodeAzureCertificateData(readCertFixture(t, "iothub-certificate.b64"))
		require.NoError(t, err)
		assert.Equal(t, []string{"90f8c29c49173c352e88fad23bf6133a27e909a0165646ab74c961635a3e0031"}, pemFingerprints(t, out))
	})

	t.Run("PKCS #7 bundle from openssl", func(t *testing.T) {
		// Synthetic: `openssl crl2pkcs7 -nocrl -certfile leaf.pem -certfile ca.pem -outform DER | base64`
		// (OpenSSL 4.1.1), wrapped at 76 columns as base64(1) writes it.
		out, err := decodeAzureCertificateData(readCertFixture(t, "openssl-chain.p7b.b64"))
		require.NoError(t, err)
		assert.Equal(t, []string{leaf, root}, pemFingerprints(t, out))
	})

	t.Run("base64 DER certificate", func(t *testing.T) {
		// Synthetic: `openssl x509 -in ca.pem -outform DER | base64`, the shape of an
		// uploaded .cer file.
		out, err := decodeAzureCertificateData(readCertFixture(t, "openssl-root.cer.b64"))
		require.NoError(t, err)
		assert.Equal(t, []string{root}, pemFingerprints(t, out))
	})

	t.Run("base64 of PEM text", func(t *testing.T) {
		// Synthetic: a certificate uploaded as PEM and returned base64-encoded; no
		// target showed this.
		der, err := base64.StdEncoding.DecodeString(strings.Join(strings.Fields(readCertFixture(t, "openssl-root.cer.b64")), ""))
		require.NoError(t, err)
		pemText := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
		out, err := decodeAzureCertificateData(base64.StdEncoding.EncodeToString(pemText))
		require.NoError(t, err)
		assert.Equal(t, []string{root}, pemFingerprints(t, out))
	})

	t.Run("raw PEM text with a PKCS7 block", func(t *testing.T) {
		// Synthetic: PEM text that was never base64-wrapped; no target showed this.
		der, err := base64.StdEncoding.DecodeString(strings.Join(strings.Fields(readCertFixture(t, "openssl-chain.p7b.b64")), ""))
		require.NoError(t, err)
		pemText := pem.EncodeToMemory(&pem.Block{Type: "PKCS7", Bytes: der})
		out, err := decodeAzureCertificateData(string(pemText))
		require.NoError(t, err)
		assert.Equal(t, []string{leaf, root}, pemFingerprints(t, out))
	})

	t.Run("empty data", func(t *testing.T) {
		// Synthetic: a Key Vault-backed certificate carries no inline data.
		out, err := decodeAzureCertificateData("  ")
		require.NoError(t, err)
		assert.Equal(t, "", out)
	})

	t.Run("not base64", func(t *testing.T) {
		// Synthetic: malformed input; no target showed this.
		_, err := decodeAzureCertificateData("not base64 at all!")
		assert.Error(t, err)
	})

	t.Run("base64 of something that is no certificate", func(t *testing.T) {
		// Synthetic: malformed input; no target showed this.
		_, err := decodeAzureCertificateData(base64.StdEncoding.EncodeToString([]byte("hello world")))
		assert.Error(t, err)
	})

	t.Run("PEM without a certificate", func(t *testing.T) {
		// Synthetic: a PEM block of another type; no target showed this.
		pemText := pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: []byte{1, 2, 3}})
		_, err := decodeAzureCertificateData(string(pemText))
		assert.Error(t, err)
	})
}

func TestCertificatesFromPKCS7(t *testing.T) {
	t.Run("DER certificate is not a PKCS #7 bundle", func(t *testing.T) {
		// Synthetic: the plain certificate must fall through to the X.509 parser.
		der, err := base64.StdEncoding.DecodeString(strings.Join(strings.Fields(readCertFixture(t, "openssl-root.cer.b64")), ""))
		require.NoError(t, err)
		_, ok, err := certificatesFromPKCS7(der)
		require.NoError(t, err)
		assert.False(t, ok)
	})
}
