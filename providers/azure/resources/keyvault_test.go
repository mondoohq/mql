// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"testing"

	"github.com/Azure/azure-sdk-for-go/sdk/security/keyvault/azkeys"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestIsKeyRotateAction(t *testing.T) {
	action := func(t string) *azkeys.LifetimeActionType {
		v := azkeys.KeyRotationPolicyAction(t)
		return &azkeys.LifetimeActionType{Type: &v}
	}

	// nil wrapper -> false (guards a nil action.Action)
	assert.False(t, isKeyRotateAction(nil))
	// non-nil wrapper with a nil Type -> false
	assert.False(t, isKeyRotateAction(&azkeys.LifetimeActionType{}))
	// exact "Rotate" -> true
	assert.True(t, isKeyRotateAction(action("Rotate")))
	// different casing -> true (the SDK compares case-insensitively)
	assert.True(t, isKeyRotateAction(action("rotate")))
	// other action ("Notify") -> false
	assert.False(t, isKeyRotateAction(action("Notify")))
}

type azureIdTestCase struct {
	url      string
	expected keyvaultid
}

func TestAzureKeyvaultIdParser(t *testing.T) {
	testCases := []azureIdTestCase{
		{
			url: "https://superdupertestkey.vault.azure.net/certificates/testcertificate",
			expected: keyvaultid{
				BaseUrl: "https://superdupertestkey.vault.azure.net",
				Vault:   "superdupertestkey",
				Type:    "certificates",
				Name:    "testcertificate",
			},
		},
		{
			url: "https://superdupertestkey.vault.azure.net/certificates/testcertificate/c2fcb0ffb06d4cfead8240b4a06b7c63",
			expected: keyvaultid{
				BaseUrl: "https://superdupertestkey.vault.azure.net",
				Vault:   "superdupertestkey",
				Type:    "certificates",
				Name:    "testcertificate",
				Version: "c2fcb0ffb06d4cfead8240b4a06b7c63",
			},
		},
		{
			url: "https://superdupertestkey.vault.azure.net/secrets/testcertificate",
			expected: keyvaultid{
				BaseUrl: "https://superdupertestkey.vault.azure.net",
				Vault:   "superdupertestkey",
				Type:    "secrets",
				Name:    "testcertificate",
			},
		},
		{
			url: "https://superdupertestkey.vault.azure.net/secrets/Test",
			expected: keyvaultid{
				BaseUrl: "https://superdupertestkey.vault.azure.net",
				Vault:   "superdupertestkey",
				Type:    "secrets",
				Name:    "Test",
			},
		},
		{
			url: "https://superdupertestkey.vault.azure.net/keys/test",
			expected: keyvaultid{
				BaseUrl: "https://superdupertestkey.vault.azure.net",
				Vault:   "superdupertestkey",
				Type:    "keys",
				Name:    "test",
			},
		},
		{
			// Managed HSM key ID: the host is <name>.managedhsm.azure.net,
			// not <name>.vault.azure.net. The regex must accept it so the
			// reused key resource can resolve kty/keySize/curve for HSM keys.
			url: "https://myhsm.managedhsm.azure.net/keys/hsmkey",
			expected: keyvaultid{
				BaseUrl: "https://myhsm.managedhsm.azure.net",
				Vault:   "myhsm",
				Type:    "keys",
				Name:    "hsmkey",
			},
		},
		{
			url: "https://myhsm.managedhsm.azure.net/keys/hsmkey/9a8b7c6d5e4f",
			expected: keyvaultid{
				BaseUrl: "https://myhsm.managedhsm.azure.net",
				Vault:   "myhsm",
				Type:    "keys",
				Name:    "hsmkey",
				Version: "9a8b7c6d5e4f",
			},
		},
	}

	for i := range testCases {
		val, err := parseKeyVaultId(testCases[i].url)
		require.NoError(t, err, testCases[i].url)
		assert.Equal(t, testCases[i].expected, *val)
	}
}

func TestAnyStrings(t *testing.T) {
	// Synthetic: a string list with a non-string element mixed in.
	assert.Equal(t, []string{"a", "b"}, anyStrings([]any{"a", 1, nil, "b"}))
	assert.Equal(t, []string{}, anyStrings(nil))
}

func TestKeyBundleExternalKeyID(t *testing.T) {
	// Synthetic: key held by an external key manager; no live target showed this.
	ext := "ext-key-01"
	got := keyBundleExternalKeyID(&azkeys.KeyBundle{Attributes: &azkeys.KeyAttributes{ExternalKey: &azkeys.ExternalKey{ID: &ext}}})
	require.NotNil(t, got)
	assert.Equal(t, "ext-key-01", *got)

	// Synthetic: absent at every level reads as null, not an empty string.
	empty := ""
	assert.Nil(t, keyBundleExternalKeyID(nil))
	assert.Nil(t, keyBundleExternalKeyID(&azkeys.KeyBundle{}))
	assert.Nil(t, keyBundleExternalKeyID(&azkeys.KeyBundle{Attributes: &azkeys.KeyAttributes{}}))
	assert.Nil(t, keyBundleExternalKeyID(&azkeys.KeyBundle{Attributes: &azkeys.KeyAttributes{ExternalKey: &azkeys.ExternalKey{}}}))
	assert.Nil(t, keyBundleExternalKeyID(&azkeys.KeyBundle{Attributes: &azkeys.KeyAttributes{ExternalKey: &azkeys.ExternalKey{ID: &empty}}}))
}

func TestDecodeKeyReleasePolicy(t *testing.T) {
	// Measured: Premium vault in eastus, RSA-HSM key created with
	// `az keyvault key create --exportable true --policy policy.json`,
	// 2026-12-03. The bytes are the encodedPolicy `az keyvault key show` printed.
	measured := []byte(`{"version":"1.0.0","anyOf":[{"authority":"https://sharedeus.eus.attest.azure.net","allOf":[{"claim":"x-ms-attestation-type","equals":"sevsnpvm"},{"claim":"x-ms-compliance-status","equals":"azure-compliant-cvm"}]}]}`)

	t.Run("policy document", func(t *testing.T) {
		doc, err := decodeKeyReleasePolicy(&azkeys.KeyReleasePolicy{EncodedPolicy: measured})
		require.NoError(t, err)
		assert.Equal(t, "1.0.0", doc["version"])
		anyOf, ok := doc["anyOf"].([]any)
		require.True(t, ok)
		require.Len(t, anyOf, 1)
		rule := anyOf[0].(map[string]any)
		assert.Equal(t, "https://sharedeus.eus.attest.azure.net", rule["authority"])
		allOf := rule["allOf"].([]any)
		require.Len(t, allOf, 2)
		assert.Equal(t, "sevsnpvm", allOf[0].(map[string]any)["equals"])
	})

	t.Run("no policy", func(t *testing.T) {
		// Measured: the plain RSA key in the same vault returned releasePolicy null.
		doc, err := decodeKeyReleasePolicy(nil)
		require.NoError(t, err)
		assert.Nil(t, doc)
		assert.False(t, hasKeyReleasePolicy(nil))
	})

	t.Run("empty policy object", func(t *testing.T) {
		// Synthetic: a policy object without a document; no target showed this.
		p := &azkeys.KeyReleasePolicy{Immutable: new(false)}
		doc, err := decodeKeyReleasePolicy(p)
		require.NoError(t, err)
		assert.Nil(t, doc)
		assert.False(t, hasKeyReleasePolicy(p))
	})

	t.Run("not JSON", func(t *testing.T) {
		// Synthetic: malformed input; no target showed this.
		_, err := decodeKeyReleasePolicy(&azkeys.KeyReleasePolicy{EncodedPolicy: []byte("eyJ2ZXJzaW9uIjoi")})
		assert.Error(t, err)
	})
}
