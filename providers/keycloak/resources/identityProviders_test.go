// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestSamlIdentityProviderSettings(t *testing.T) {
	// Measured: config of a SAML identity provider on Keycloak 26.4,
	// 2026-12-09, without the certificates.
	config := map[string]string{
		"validateSignature":       "true",
		"wantAssertionsSigned":    "true",
		"syncMode":                "LEGACY",
		"singleSignOnServiceUrl":  "https://idp.example.com/sso",
		"wantAuthnRequestsSigned": "true",
		"encryptionAlgorithm":     "RSA-OAEP",
		"signatureAlgorithm":      "RSA_SHA256",
		"wantAssertionsEncrypted": "false",
	}
	got := samlIdentityProviderSettings("saml", config)

	assert.Equal(t, "RSA_SHA256", got["signatureAlgorithm"].Value)
	assert.Equal(t, true, got["wantAuthnRequestsSigned"].Value)
	assert.Equal(t, true, got["wantAssertionsSigned"].Value)
	assert.Equal(t, false, got["wantAssertionsEncrypted"].Value)
	assert.Equal(t, "RSA-OAEP", got["encryptionAlgorithm"].Value)
}

func TestSamlIdentityProviderSettingsOfAnOidcProvider(t *testing.T) {
	// Measured: an OpenID Connect provider on Keycloak 26.4 carries none of
	// the SAML settings; they read null, not false.
	got := samlIdentityProviderSettings("oidc", map[string]string{"syncMode": "LEGACY"})
	require.Len(t, got, 5)
	for name, v := range got {
		assert.Nil(t, v.Value, name)
	}
}

func TestSigningCertificatesNullForNonSaml(t *testing.T) {
	// Synthetic: an OIDC provider has no SAML signing certificates to list.
	i := &mqlKeycloakIdentityProvider{}
	i.ProviderId.Data = "oidc"
	got, err := i.signingCertificates()
	require.NoError(t, err)
	assert.Nil(t, got)
	assert.True(t, i.SigningCertificates.IsNull())
}
