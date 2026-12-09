// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"encoding/json"
	"testing"

	"github.com/okta/okta-sdk-golang/v6/okta"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/providers-sdk/v1/util/convert"
)

// The inputs are marshaled from the SDK's own application types, so the JSON
// keys read here are the ones the API serves rather than ones written by hand
// next to the decoder.
func mustJSON(t *testing.T, v any) json.RawMessage {
	t.Helper()
	raw, err := json.Marshal(v)
	require.NoError(t, err)
	return raw
}

func TestDecodeOktaAppCryptoSettings(t *testing.T) {
	t.Run("SAML application", func(t *testing.T) {
		// Synthetic: no Okta org was available; values are ones the API
		// documents for these settings.
		settings := mustJSON(t, okta.SamlApplicationSettings{
			SignOn: &okta.SamlApplicationSettingsSignOn{
				SignatureAlgorithm: "RSA_SHA1",
				DigestAlgorithm:    "SHA1",
				AssertionEncryption: &okta.SamlAssertionEncryption{
					Enabled:               okta.PtrBool(true),
					EncryptionAlgorithm:   okta.PtrString("AES256_GCM"),
					KeyTransportAlgorithm: okta.PtrString("RSA_15"),
					X5c:                   []string{"MIIB"},
				},
				SpCertificate: &okta.SamlSpCertificate{X5c: []string{"MIIC"}},
			},
		})
		got := decodeOktaAppCryptoSettings("0oa1", settings, nil)
		signOn := got.Settings.SignOn
		assert.Equal(t, "RSA_SHA1", signOn.SignatureAlgorithm)
		assert.Equal(t, "SHA1", signOn.DigestAlgorithm)
		assert.True(t, signOn.AssertionEncryption.Enabled)
		assert.Equal(t, "AES256_GCM", signOn.AssertionEncryption.EncryptionAlgorithm)
		assert.Equal(t, "RSA_15", signOn.AssertionEncryption.KeyTransportAlgorithm)
		assert.Empty(t, got.Settings.OauthClient.IdTokenEncryptedResponseAlg)
		assert.Empty(t, got.Credentials.OauthClient.TokenEndpointAuthMethod)

		// The certificate accessors read the settings dict, not the struct.
		dict, err := convert.JsonToDict(settings)
		require.NoError(t, err)
		assert.Equal(t, []string{"MIIB"}, appSettingsX5c(dict, "signOn", "assertionEncryption", "x5c"))
		assert.Equal(t, []string{"MIIC"}, appSettingsX5c(dict, "signOn", "spCertificate", "x5c"))
	})

	t.Run("OIDC application", func(t *testing.T) {
		// Synthetic: no Okta org was available.
		settings := mustJSON(t, okta.OpenIdConnectApplicationSettings{
			OauthClient: &okta.OpenIdConnectApplicationSettingsClient{
				IdTokenEncryptedResponseAlg: okta.PtrString("RSA-OAEP-256"),
				RequestObjectSigningAlg:     okta.PtrString("RS256"),
			},
		})
		credentials := mustJSON(t, okta.OAuthApplicationCredentials{
			OauthClient: &okta.ApplicationCredentialsOAuthClient{
				TokenEndpointAuthMethod: okta.PtrString("private_key_jwt"),
			},
		})
		got := decodeOktaAppCryptoSettings("0oa2", settings, credentials)
		assert.Equal(t, "RSA-OAEP-256", got.Settings.OauthClient.IdTokenEncryptedResponseAlg)
		assert.Equal(t, "RS256", got.Settings.OauthClient.RequestObjectSigningAlg)
		assert.Equal(t, "private_key_jwt", got.Credentials.OauthClient.TokenEndpointAuthMethod)
		assert.Empty(t, got.Settings.SignOn.SignatureAlgorithm)
		assert.False(t, got.Settings.SignOn.AssertionEncryption.Enabled)
	})

	t.Run("absent and null blocks read empty", func(t *testing.T) {
		got := decodeOktaAppCryptoSettings("0oa3", nil, json.RawMessage("null"))
		assert.Equal(t, &oktaAppCryptoSettings{}, got)
	})

	t.Run("unexpected shape is left empty instead of failing", func(t *testing.T) {
		// Synthetic: signOn as a string, which no application type serves.
		got := decodeOktaAppCryptoSettings("0oa4",
			json.RawMessage(`{"signOn":"x"}`),
			json.RawMessage(`{"oauthClient":{"token_endpoint_auth_method":"none"}}`))
		assert.Empty(t, got.Settings.SignOn.SignatureAlgorithm)
		assert.Equal(t, "none", got.Credentials.OauthClient.TokenEndpointAuthMethod)
	})
}

func TestAppSettingsX5c(t *testing.T) {
	assert.Nil(t, appSettingsX5c(nil, "signOn", "spCertificate", "x5c"))
	assert.Nil(t, appSettingsX5c(map[string]any{"signOn": "x"}, "signOn", "spCertificate", "x5c"))
	assert.Nil(t, appSettingsX5c(map[string]any{"signOn": map[string]any{}}, "signOn", "spCertificate", "x5c"))
}
