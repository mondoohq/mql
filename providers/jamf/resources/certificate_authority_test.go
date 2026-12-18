// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"encoding/json"
	"testing"
	"time"

	"github.com/deploymenttheory/go-api-sdk-jamfpro/sdk/jamfpro"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/types"
)

// Synthetic: a GET /api/v1/pki/certificate-authority/active body in the shape
// the Jamf Pro API reference documents. The values come from a self-signed CA
// generated with `openssl req -x509 -newkey rsa:2048 -days 3650
// -set_serial 0x00bc43bea0` (keyUsage digitalSignature,keyCertSign,cRLSign;
// extendedKeyUsage clientAuth); no Jamf Pro instance was queried.
const activeCAFixture = `{
  "subjectX500Principal": "CN=Jamf JSS Built-in Certificate Authority",
  "issuerX500Principal": "CN=Jamf JSS Built-in Certificate Authority",
  "serialNumber": "00bc43bea0",
  "version": 3,
  "notAfter": 2112238728,
  "notBefore": 1796878728,
  "signature": {
    "algorithm": "SHA256withRSA",
    "algorithmOid": "1.2.840.113549.1.1.11",
    "value": "3a0f"
  },
  "keyUsage": ["digitalSignature", "keyCertSign", "cRLSign"],
  "keyUsageExtended": ["1.3.6.1.5.5.7.3.2"],
  "sha1Fingerprint": "448a7cc4d899d6a1821258133c24c023a5f558d9",
  "sha256Fingerprint": "618bd944c7aaa590f16444f125bdda0badb8703b96ea64f1474362a14751caf3"
}`

func TestCertificateAuthorityArgs(t *testing.T) {
	var info jamfpro.ResponseActiveCertificateAuthority
	require.NoError(t, json.Unmarshal([]byte(activeCAFixture), &info))

	args := certificateAuthorityArgs(&info)

	assert.Equal(t, "CN=Jamf JSS Built-in Certificate Authority", args["subject"].Value)
	assert.Equal(t, "CN=Jamf JSS Built-in Certificate Authority", args["issuer"].Value)
	assert.Equal(t, "00bc43bea0", args["serialNumber"].Value)
	// openssl: notBefore=2026-12-10 04:58:48Z, notAfter=2036-12-07 04:58:48Z
	assert.Equal(t, time.Date(2026, 12, 10, 4, 58, 48, 0, time.UTC), *args["notBefore"].Value.(*time.Time))
	assert.Equal(t, time.Date(2036, 12, 7, 4, 58, 48, 0, time.UTC), *args["notAfter"].Value.(*time.Time))
	assert.Equal(t, "SHA256withRSA", args["signatureAlgorithm"].Value)
	assert.Equal(t, "1.2.840.113549.1.1.11", args["signatureAlgorithmOid"].Value)
	assert.Equal(t, []any{"digitalSignature", "keyCertSign", "cRLSign"}, args["keyUsage"].Value)
	assert.Equal(t, []any{"1.3.6.1.5.5.7.3.2"}, args["extendedKeyUsage"].Value)
	assert.Equal(t, "618bd944c7aaa590f16444f125bdda0badb8703b96ea64f1474362a14751caf3", args["sha256Fingerprint"].Value)
}

func TestCertificateAuthorityArgs_AbsentFieldsAreNull(t *testing.T) {
	// Synthetic: an empty object; no instance returned this.
	var info jamfpro.ResponseActiveCertificateAuthority
	require.NoError(t, json.Unmarshal([]byte(`{}`), &info))

	args := certificateAuthorityArgs(&info)
	for _, f := range []string{
		"subject", "issuer", "serialNumber", "notBefore", "notAfter",
		"signatureAlgorithm", "signatureAlgorithmOid", "keyUsage",
		"extendedKeyUsage", "sha256Fingerprint",
	} {
		assert.Equal(t, types.Nil, args[f].Type, "field %q must be null when absent", f)
	}
}

func TestCertificateAuthorityArgs_EmptyListStaysEmpty(t *testing.T) {
	// Synthetic: a CA without extended key usage; no instance returned this.
	var info jamfpro.ResponseActiveCertificateAuthority
	require.NoError(t, json.Unmarshal([]byte(`{"keyUsageExtended": []}`), &info))

	args := certificateAuthorityArgs(&info)
	assert.Equal(t, types.Array(types.String), args["extendedKeyUsage"].Type)
	assert.Equal(t, []any{}, args["extendedKeyUsage"].Value)
}

func TestJamfEpochTime(t *testing.T) {
	// Synthetic: the API reference example notBefore, as seconds and as milliseconds.
	want := time.Date(2021, 1, 31, 19, 9, 39, 0, time.UTC)
	assert.Equal(t, want, *jamfEpochTime(1612120179))
	assert.Equal(t, want, *jamfEpochTime(1612120179000))
	// Synthetic: absent value.
	assert.Nil(t, jamfEpochTime(0))
	assert.Nil(t, jamfEpochTime(-1))
}
