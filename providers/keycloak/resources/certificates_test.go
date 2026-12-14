// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"crypto/x509"
	"encoding/pem"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Measured: certificate of the generated RS256 realm key, from
// GET /admin/realms/certs/keys on Keycloak 26.4 (quay.io/keycloak/keycloak:26.4),
// 2026-12-09. Keycloak stores it as bare base64 DER.
const measuredRealmKeyCertificate = "MIICmTCCAYECBgGiXQ0IQzANBgkqhkiG9w0BAQsFADAQMQ4wDAYDVQQDDAVjZXJ0czAeFw0yNjEy" +
	"MDkyMzAyNDRaFw0zNjEyMDkyMzA0MjRaMBAxDjAMBgNVBAMMBWNlcnRzMIIBIjANBgkqhkiG9w0B" +
	"AQEFAAOCAQ8AMIIBCgKCAQEAtHEUV9hVdyQ9ua2oitgnLVmuENNr/h+Zy8K+FEySkyhLusmkmb2C" +
	"j6ffqfaD8tIYQ6LIxA79x8BlczkspqnOmsZ1AguLqEB+8K6ranIbTr0W+YfwXLLpU1rLKElIeu9p" +
	"UyQqHE1dGlu8W0GOxPN5Go10oLrjF8Frqaoy+tJCWCbdQcHdrUE4WDGHqz1JTKlV9I4Wf1v+LrKM" +
	"mw+czFXLx57Ij/iEMeYaMN6T7ruj0g1zZqrz6l2H/+PZmxwbXpFdhMY/EY1VufA0ErdQkG5B9vQj" +
	"jNixRFWPJsI7h/6JTPWQX90C3AcdFDRkcBANCEaqnldkDpV9i61alXjbEu0CSQIDAQABMA0GCSqG" +
	"SIb3DQEBCwUAA4IBAQCZrGkfu9a/yeccXjmdih2N0uqYZrQMrBvUO3E0Oz8774JJ1wSrlF0Ov92k" +
	"oJ73K/56hOc8d1Of8ypxXQXcfDxka4qANzkyys9xkwwAWw/lfesW2iD07LG7Dd4qiB+H1iOF6d7Q" +
	"uiOW5V2easQsOSBeKyB7OuEkVuJQErev74ZUOdaFP8VWkFfwedLo2Mh9u1tdTrWUXPIZRItWLd7F" +
	"dyYZfw3p51D1Y4EjC1I9lM0FqTFjcdBNTR/uKm2ykweslXUjtVIYF8zQxKza2CHMA3P979f9s+ik" +
	"B3Mj9bb6qSgIRu1GsEJfdwmrChY49Iejgl5G0c/kjJ71nhB0a1ajvJMu"

// Measured: an ECDSA P-256 certificate (CN=upstream-idp-2) as Keycloak 26.4
// stored it in a SAML identity provider's signingCertificate, 2026-12-09.
const measuredIdpSigningCertificate = "MIIBZTCCAQygAwIBAgIUIpV7tsw/F6hnJLktxfQ0yFceEo4wCgYIKoZIzj0EAwIwGTEXMBUGA1UE" +
	"AwwOdXBzdHJlYW0taWRwLTIwHhcNMjYxMjA5MjMwNDIzWhcNMjcxMjA5MjMwNDIzWjAZMRcwFQYD" +
	"VQQDDA51cHN0cmVhbS1pZHAtMjBZMBMGByqGSM49AgEGCCqGSM49AwEHA0IABG7IBIDt0WvfomA2" +
	"rth+HZ6mrZqIVeVBpyUrzswn8n0/I+xaQmYhyjBF0vAi/ELuy2K4vmRAZGe2Z3zbndoZRRmjMjAw" +
	"MB0GA1UdDgQWBBQla72OTkw+Bw2n2ZmwLtlSKNbegDAPBgNVHRMBAf8EBTADAQH/MAoGCCqGSM49" +
	"BAMCA0cAMEQCICdm23OSPf7XQFbbCBlO0ZhpePzOqqrNrBqqTlYM6MwcAiANi9bWs2SbCNORKDtR" +
	"ASjwiLa6koJS9VBwXVvGyZDDcQ=="

// decodeBundle reads every PEM block of a bundle back into certificates.
func decodeBundle(t *testing.T, bundle string) []*x509.Certificate {
	t.Helper()
	var certs []*x509.Certificate
	rest := []byte(bundle)
	for {
		var block *pem.Block
		block, rest = pem.Decode(rest)
		if block == nil {
			break
		}
		require.Equal(t, "CERTIFICATE", block.Type)
		cert, err := x509.ParseCertificate(block.Bytes)
		require.NoError(t, err)
		certs = append(certs, cert)
	}
	return certs
}

func TestCertificatePEMWrapsBase64DER(t *testing.T) {
	bundle, err := certificatePEM(measuredRealmKeyCertificate)
	require.NoError(t, err)

	certs := decodeBundle(t, bundle)
	require.Len(t, certs, 1)
	// Keycloak names the certificate of a generated realm key after the realm.
	assert.Equal(t, "certs", certs[0].Subject.CommonName)
	assert.Equal(t, x509.RSA, certs[0].PublicKeyAlgorithm)
}

func TestCertificatePEMSplitsACommaSeparatedList(t *testing.T) {
	// Measured: Keycloak 26.4 kept two signing certificates of a SAML
	// identity provider in one value, separated by a comma.
	bundle, err := certificatePEM(measuredRealmKeyCertificate + "," + measuredIdpSigningCertificate)
	require.NoError(t, err)

	certs := decodeBundle(t, bundle)
	require.Len(t, certs, 2)
	assert.Equal(t, "certs", certs[0].Subject.CommonName)
	assert.Equal(t, "upstream-idp-2", certs[1].Subject.CommonName)
	assert.Equal(t, x509.ECDSA, certs[1].PublicKeyAlgorithm)
}

func TestCertificatePEMToleratesLineBreaksAndPEM(t *testing.T) {
	// Synthetic: a certificate pasted with line breaks inside its base64 body,
	// and one pasted as PEM; no target showed this.
	wrapped := measuredIdpSigningCertificate[:40] + "\n" + measuredIdpSigningCertificate[40:]
	asPEM, err := certificatePEM(measuredRealmKeyCertificate)
	require.NoError(t, err)

	bundle, err := certificatePEM(wrapped + ", " + strings.TrimSpace(asPEM))
	require.NoError(t, err)

	certs := decodeBundle(t, bundle)
	require.Len(t, certs, 2)
	assert.Equal(t, "upstream-idp-2", certs[0].Subject.CommonName)
	assert.Equal(t, "certs", certs[1].Subject.CommonName)
}

func TestCertificatePEMOfEmptyData(t *testing.T) {
	// Synthetic: a key without a certificate, such as an HMAC key, and a list
	// with empty entries.
	for _, data := range []string{"", "  ", ",", " , "} {
		bundle, err := certificatePEM(data)
		require.NoError(t, err)
		assert.Empty(t, bundle, "data %q", data)
	}
}

func TestCertificatePEMRejectsMalformedData(t *testing.T) {
	// Synthetic: an entry that is neither PEM nor base64 must be an error,
	// not an empty list that reads as "no certificate".
	_, err := certificatePEM(measuredRealmKeyCertificate + ",not*base64")
	require.Error(t, err)
	assert.Contains(t, err.Error(), "certificate 2")
}
