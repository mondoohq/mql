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
	"go.mondoo.com/mql/llx"
)

// testCertificateDER returns a freshly generated self-signed certificate.
func testCertificateDER(t *testing.T, cn string) []byte {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: cn},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	require.NoError(t, err)
	return der
}

// parsedCommonNames decodes a PEM bundle and returns the subject common names
// of its certificates, so a test can check the bundle round-trips through the
// same parser the network provider uses.
func parsedCommonNames(t *testing.T, bundle string) []string {
	t.Helper()
	names := []string{}
	data := []byte(bundle)
	for {
		var block *pem.Block
		block, data = pem.Decode(data)
		if block == nil {
			break
		}
		cert, err := x509.ParseCertificate(block.Bytes)
		require.NoError(t, err)
		names = append(names, cert.Subject.CommonName)
	}
	return names
}

func TestCertificateBundle(t *testing.T) {
	der := testCertificateDER(t, "leaf.example.com")
	pemText := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))

	t.Run("blank is empty", func(t *testing.T) {
		// Synthetic: absent certificate content; no target showed this.
		assert.Equal(t, "", certificateBundle(""))
		assert.Equal(t, "", certificateBundle("  \n "))
	})

	t.Run("PEM passes through", func(t *testing.T) {
		// Synthetic: PEM as RDS, API Gateway and CAS return it.
		assert.Equal(t, []string{"leaf.example.com"}, parsedCommonNames(t, certificateBundle(pemText)))
	})

	t.Run("escaped line breaks are restored", func(t *testing.T) {
		// Synthetic: KMS documents CaCertificateChainPem with literal \r\n
		// sequences; no target showed this.
		escaped := strings.ReplaceAll(strings.TrimSpace(pemText), "\n", `\r\n`)
		assert.NotContains(t, escaped, "\n")
		assert.Equal(t, []string{"leaf.example.com"}, parsedCommonNames(t, certificateBundle(escaped)))
	})

	t.Run("bare base64 DER is wrapped", func(t *testing.T) {
		// Synthetic: CloudSSO X509Certificate and SAML metadata carry base64
		// DER without PEM armor.
		b64 := base64.StdEncoding.EncodeToString(der)
		wrapped := b64[:40] + "\n  " + b64[40:]
		assert.Equal(t, []string{"leaf.example.com"}, parsedCommonNames(t, certificateBundle(wrapped)))
	})

	t.Run("text that is neither is handed on as is", func(t *testing.T) {
		// Synthetic: garbage content must reach the parser, which reports it,
		// rather than turn into an empty bundle that reads as "no certificate".
		assert.Equal(t, "not a certificate!", certificateBundle("not a certificate!"))
	})
}

func TestCertificateBundles(t *testing.T) {
	// Synthetic: two CloudSSO signing certificates, one blank entry.
	a := base64.StdEncoding.EncodeToString(testCertificateDER(t, "a"))
	b := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: testCertificateDER(t, "b")}))
	bundle := certificateBundles([]string{a, "", b})
	assert.Equal(t, []string{"a", "b"}, parsedCommonNames(t, bundle))
	assert.Equal(t, "", certificateBundles(nil))
}

// samlMetadata builds a base64 encoded SAML metadata document.
func samlMetadata(body string) string {
	doc := `<?xml version="1.0"?>
<md:EntityDescriptor xmlns:md="urn:oasis:names:tc:SAML:2.0:metadata" xmlns:ds="http://www.w3.org/2000/09/xmldsig#" entityID="http://idp.example.com">` + body + `</md:EntityDescriptor>`
	return base64.StdEncoding.EncodeToString([]byte(doc))
}

func keyDescriptor(use, cert string) string {
	attr := ""
	if use != "" {
		attr = ` use="` + use + `"`
	}
	return `<md:KeyDescriptor` + attr + `><ds:KeyInfo><ds:X509Data><ds:X509Certificate>
` + cert + `
</ds:X509Certificate></ds:X509Data></ds:KeyInfo></md:KeyDescriptor>`
}

func TestSamlMetadataCertificates(t *testing.T) {
	signing := base64.StdEncoding.EncodeToString(testCertificateDER(t, "signing"))
	both := base64.StdEncoding.EncodeToString(testCertificateDER(t, "both"))
	encryption := base64.StdEncoding.EncodeToString(testCertificateDER(t, "encryption"))
	metadataSigner := base64.StdEncoding.EncodeToString(testCertificateDER(t, "metadata-signer"))

	t.Run("signing and unmarked keys, encryption and metadata signature skipped", func(t *testing.T) {
		// Synthetic: IdP metadata shaped after the SAML 2.0 metadata schema;
		// no target showed this.
		doc := samlMetadata(`<ds:Signature><ds:KeyInfo><ds:X509Data><ds:X509Certificate>` + metadataSigner + `</ds:X509Certificate></ds:X509Data></ds:KeyInfo></ds:Signature>
<md:IDPSSODescriptor>` +
			keyDescriptor("signing", signing) +
			keyDescriptor("", both) +
			keyDescriptor("encryption", encryption) +
			keyDescriptor("signing", signing) +
			`</md:IDPSSODescriptor>`)
		got, err := samlMetadataCertificates(doc)
		require.NoError(t, err)
		assert.Equal(t, []string{signing, both}, got)
		assert.Equal(t, []string{"signing", "both"}, parsedCommonNames(t, certificateBundles(got)))
	})

	t.Run("blank metadata", func(t *testing.T) {
		// Synthetic: provider without metadata; no target showed this.
		got, err := samlMetadataCertificates("")
		require.NoError(t, err)
		assert.Empty(t, got)
	})

	t.Run("metadata without keys", func(t *testing.T) {
		// Synthetic: no target showed this.
		got, err := samlMetadataCertificates(samlMetadata(`<md:IDPSSODescriptor/>`))
		require.NoError(t, err)
		assert.Empty(t, got)
	})

	t.Run("invalid base64 is malformed data", func(t *testing.T) {
		// Synthetic: no target showed this.
		_, err := samlMetadataCertificates("%%%")
		require.Error(t, err)
		assert.Equal(t, llx.ErrorKind_ERROR_KIND_MALFORMED_DATA, llx.KindOf(err))
	})

	t.Run("invalid XML is malformed data", func(t *testing.T) {
		// Synthetic: no target showed this.
		_, err := samlMetadataCertificates(base64.StdEncoding.EncodeToString([]byte("<md:EntityDescriptor><unclosed>")))
		require.Error(t, err)
		assert.Equal(t, llx.ErrorKind_ERROR_KIND_MALFORMED_DATA, llx.KindOf(err))
	})
}

func TestCasCertificateID(t *testing.T) {
	cases := []struct {
		ref  string
		id   int64
		want bool
	}{
		// Synthetic: the <id>-<region> form ALB, NLB and WAF use for a
		// Certificate Management Service certificate.
		{"12345-cn-hangzhou", 12345, true},
		{"12345-ap-southeast-1", 12345, true},
		// Synthetic: a bare id, as CLB's AliCloudCertificateId carries it.
		{"775", 775, true},
		{" 775 ", 775, true},
		// Synthetic: a CLB-native server certificate id names no CAS certificate.
		{"1231579085529123_166f8204689_1714763408_709415813", 0, false},
		{"", 0, false},
		{"-cn-hangzhou", 0, false},
		{"abc-cn-hangzhou", 0, false},
		{"0", 0, false},
	}
	for _, c := range cases {
		id, ok := casCertificateID(c.ref)
		assert.Equal(t, c.want, ok, c.ref)
		assert.Equal(t, c.id, id, c.ref)
	}
}

func TestAnyStrings(t *testing.T) {
	assert.Equal(t, []string{"a", "b"}, anyStrings([]any{"a", "", nil, 3, "b"}))
	assert.Empty(t, anyStrings(nil))
}
