// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Measured: attribute names of a SAML client created with no attributes on
// Keycloak 26.4, 2026-12-09. Keycloak generated a key pair for it and
// returned the private key in clear text. Values are shortened.
var measuredSamlClientAttributes = map[string]string{
	"client.secret.creation.time":            "1765321484",
	"realm_client":                           "false",
	"saml.allow.ecp.flow":                    "false",
	"saml.artifact.binding.identifier":       "tv2KwKcGW8xQc8F4GUT8Ov1Q1q0=",
	"saml.authnstatement":                    "true",
	"saml.client.signature":                  "true",
	"saml.force.post.binding":                "true",
	"saml.server.signature":                  "true",
	"saml.signature.algorithm":               "RSA_SHA256",
	"saml.signing.certificate":               "MIIEqTCCApECBgGiXQ0OXDANBgkqhk",
	"saml.signing.private.key":               "MIIJJwIBAAKCAgEAm2EgRoxtyq3xRA",
	"saml_force_name_id_format":              "false",
	"saml_name_id_format":                    "username",
	"saml_signature_canonicalization_method": "http://www.w3.org/2001/10/xml-exc-c14n#",
}

func TestPublicAttributesDropsPrivateKeys(t *testing.T) {
	attrs := PublicAttributes(measuredSamlClientAttributes)

	assert.NotContains(t, attrs, "saml.signing.private.key")
	// The certificate is public and stays.
	assert.Equal(t, "MIIEqTCCApECBgGiXQ0OXDANBgkqhk", attrs["saml.signing.certificate"])
	assert.Len(t, attrs, len(measuredSamlClientAttributes)-1)

	// Synthetic: the encryption key pair Keycloak keeps beside the signing one.
	attrs = PublicAttributes(map[string]string{
		"saml.encryption.private.key": "MIIE",
		"saml.encryption.certificate": "MIIC",
	})
	assert.Equal(t, map[string]string{"saml.encryption.certificate": "MIIC"}, attrs)
}

func TestSamlClientSettingsOfASamlClient(t *testing.T) {
	// Measured: a SAML client configured with encryption on Keycloak 26.4,
	// 2026-12-09.
	attrs := map[string]string{
		"saml.signature.algorithm":     "RSA_SHA512",
		"saml.server.signature":        "true",
		"saml.client.signature":        "true",
		"saml.encrypt":                 "true",
		"saml.encryption.algorithm":    "http://www.w3.org/2009/xmlenc11#aes256-gcm",
		"saml.encryption.keyAlgorithm": "http://www.w3.org/2009/xmlenc11#rsa-oaep",
		"saml.encryption.digestMethod": "http://www.w3.org/2001/04/xmlenc#sha512",
	}
	got := samlClientSettings("saml", attrs)

	assert.Equal(t, "RSA_SHA512", got["samlSignatureAlgorithm"].Value)
	assert.Equal(t, true, got["samlServerSignature"].Value)
	// Absent from the client, which Keycloak reads as off.
	assert.Equal(t, false, got["samlAssertionSignature"].Value)
	assert.Equal(t, true, got["samlClientSignature"].Value)
	assert.Equal(t, true, got["samlEncrypt"].Value)
	assert.Equal(t, "http://www.w3.org/2009/xmlenc11#aes256-gcm", got["samlEncryptionAlgorithm"].Value)
	assert.Equal(t, "http://www.w3.org/2009/xmlenc11#rsa-oaep", got["samlEncryptionKeyAlgorithm"].Value)
	assert.Equal(t, "http://www.w3.org/2001/04/xmlenc#sha512", got["samlEncryptionDigestMethod"].Value)
}

func TestSamlClientSettingsDefaultSignatureAlgorithm(t *testing.T) {
	// Synthetic: a SAML client imported without a signature algorithm;
	// Keycloak 26.4 writes one on create, so no target showed this.
	got := samlClientSettings("saml", map[string]string{})
	assert.Equal(t, "RSA_SHA256", got["samlSignatureAlgorithm"].Value)
	assert.Equal(t, false, got["samlEncrypt"].Value)
	assert.Equal(t, "", got["samlEncryptionAlgorithm"].Value)
}

func TestSamlClientSettingsOfAnOidcClient(t *testing.T) {
	// Synthetic: SAML settings on an OpenID Connect client mean nothing, so
	// every one is null rather than false.
	got := samlClientSettings("openid-connect", map[string]string{"saml.encrypt": "true"})
	require.Len(t, got, 8)
	for name, v := range got {
		assert.Nil(t, v.Value, name)
	}
}
