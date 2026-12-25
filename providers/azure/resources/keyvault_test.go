// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"testing"

	"github.com/Azure/azure-sdk-for-go/sdk/azcore/to"
	"github.com/Azure/azure-sdk-for-go/sdk/resourcemanager/keyvault/armkeyvault/v2"
	"github.com/Azure/azure-sdk-for-go/sdk/security/keyvault/azcertificates"
	"github.com/Azure/azure-sdk-for-go/sdk/security/keyvault/azkeys"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/llx"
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

// Synthetic: IDs whose text before .vault.azure.net would make another host
// the base URL; no real Key Vault ID has these characters in the vault name.
func TestAzureKeyvaultIdParserRejectsOtherHosts(t *testing.T) {
	for _, u := range []string{
		"https://evil.example#.vault.azure.net/keys/k",
		"https://evil.example?.vault.azure.net/keys/k",
		"https://evil.example/x.vault.azure.net/keys/k",
		"https://user@evil.example:443@x.vault.azure.net/keys/k",
		"https://evil.example:8443.vault.azure.net/keys/k",
		"https://a.b.vault.azure.net/keys/k",
		"https://.vault.azure.net/keys/k",
	} {
		_, err := parseKeyVaultId(u)
		assert.Error(t, err, u)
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

func TestKeyVaultCertificatePolicyArgs(t *testing.T) {
	const id = "https://vault.vault.azure.net/certificates/cert"

	// Synthetic: an EC policy as Key Vault returns it, with no key size and no
	// subject; no target showed this.
	t.Run("EC key leaves keySize null, not zero", func(t *testing.T) {
		x509Args, keyArgs, issuerArgs := keyVaultCertificatePolicyArgs(id, azcertificates.CertificatePolicy{
			KeyProperties: &azcertificates.KeyProperties{
				KeyType:    to.Ptr(azcertificates.KeyTypeEC),
				Curve:      to.Ptr(azcertificates.CurveNameP256),
				Exportable: to.Ptr(true),
			},
			X509CertificateProperties: &azcertificates.X509CertificateProperties{
				EnhancedKeyUsage: []*string{to.Ptr("1.3.6.1.5.5.7.3.1"), nil},
			},
		})
		require.NotNil(t, keyArgs)
		assert.Equal(t, "EC", keyArgs["keyType"].Value)
		assert.Equal(t, "P-256", keyArgs["curve"].Value)
		assert.Equal(t, true, keyArgs["exportable"].Value)
		assert.Same(t, llx.NilData, keyArgs["keySize"])
		assert.Same(t, llx.NilData, keyArgs["reuseKey"])

		require.NotNil(t, x509Args)
		assert.Same(t, llx.NilData, x509Args["subject"])
		assert.Same(t, llx.NilData, x509Args["validityInMonths"])
		assert.Equal(t, []any{"1.3.6.1.5.5.7.3.1"}, x509Args["ekus"].Value)

		assert.Nil(t, issuerArgs, "absent issuer parameters must not become an empty resource")
	})

	// Synthetic: an RSA policy with every section set; no target showed this.
	t.Run("RSA key with all sections", func(t *testing.T) {
		x509Args, keyArgs, issuerArgs := keyVaultCertificatePolicyArgs(id, azcertificates.CertificatePolicy{
			KeyProperties: &azcertificates.KeyProperties{
				KeyType: to.Ptr(azcertificates.KeyTypeRSA),
				KeySize: to.Ptr(int32(2048)),
			},
			X509CertificateProperties: &azcertificates.X509CertificateProperties{
				Subject:          to.Ptr("CN=example"),
				ValidityInMonths: to.Ptr(int32(12)),
			},
			IssuerParameters: &azcertificates.IssuerParameters{Name: to.Ptr("Self")},
		})
		assert.Equal(t, int64(2048), keyArgs["keySize"].Value)
		assert.Same(t, llx.NilData, keyArgs["curve"])
		assert.Equal(t, "CN=example", x509Args["subject"].Value)
		assert.Equal(t, int64(12), x509Args["validityInMonths"].Value)
		require.NotNil(t, issuerArgs)
		assert.Equal(t, "Self", issuerArgs["name"].Value)
		assert.Same(t, llx.NilData, issuerArgs["certificateType"])
		assert.Equal(t, id+"/policy/issuerParameters", issuerArgs["__id"].Value)
	})

	t.Run("empty policy yields no sections", func(t *testing.T) {
		x509Args, keyArgs, issuerArgs := keyVaultCertificatePolicyArgs(id, azcertificates.CertificatePolicy{})
		assert.Nil(t, x509Args)
		assert.Nil(t, keyArgs)
		assert.Nil(t, issuerArgs)
	})
}

func TestKeyVaultCertificatePlatformManagedUsage(t *testing.T) {
	// Synthetic: a policy body with a platformManaged section as the 2026-04-01
	// spec defines it, decoded by the SDK; no target showed this.
	t.Run("platform managed", func(t *testing.T) {
		var p azcertificates.CertificatePolicy
		require.NoError(t, p.UnmarshalJSON([]byte(`{
			"platformManaged": {
				"certificateUsage": "example-usage",
				"metadata": {"owner": "platform"}
			}
		}`)))
		assert.Equal(t, "example-usage", keyVaultCertificatePlatformManagedUsage(p).Value)
	})

	// Synthetic: an ordinary customer-managed certificate policy; no target showed this.
	t.Run("not platform managed", func(t *testing.T) {
		usage := keyVaultCertificatePlatformManagedUsage(azcertificates.CertificatePolicy{
			KeyProperties: &azcertificates.KeyProperties{KeyType: to.Ptr(azcertificates.KeyTypeRSA)},
		})
		assert.Same(t, llx.NilData, usage)
	})
}

func TestKeyVaultCertificateIDForSecret(t *testing.T) {
	// Synthetic: Key Vault object IDs follow https://<vault>/<type>/<name>[/<version>];
	// a certificate keeps its PFX in a managed secret of the same name and
	// version. No vault with readable certificates was available to measure.
	assert.Equal(t, "https://example.vault.azure.net/certificates/tls-ca/0123456789abcdef0123456789abcdef",
		keyVaultCertificateIDForSecret("https://example.vault.azure.net/secrets/tls-ca/0123456789abcdef0123456789abcdef", true))
	assert.Equal(t, "https://example.vault.azure.net/certificates/tls-ca",
		keyVaultCertificateIDForSecret("https://example.vault.azure.net/secrets/tls-ca", true), "a versionless reference stays versionless")

	// Synthetic: a plain secret has no certificate, whatever its name.
	assert.Empty(t, keyVaultCertificateIDForSecret("https://example.vault.azure.net/secrets/tls-ca/0123456789abcdef0123456789abcdef", false))
	// Synthetic: only secret IDs are translated.
	assert.Empty(t, keyVaultCertificateIDForSecret("https://example.vault.azure.net/keys/tls-ca", true))
	assert.Empty(t, keyVaultCertificateIDForSecret("not a key vault id", true))
	assert.Empty(t, keyVaultCertificateIDForSecret("", true))
}

// Synthetic: vault records that turn Azure RBAC on, off, or do not mention it.
func TestVaultRbacAuthorizationEnabled(t *testing.T) {
	for name, tc := range map[string]struct {
		setting *bool
		want    bool
	}{
		"on":           {new(true), true},
		"off":          {new(false), false},
		"not reported": {nil, false},
	} {
		t.Run(name, func(t *testing.T) {
			res, err := vaultToMql(cacheIDTestRuntime(), &armkeyvault.Vault{
				ID:         new("/subscriptions/s/resourceGroups/rg/providers/Microsoft.KeyVault/vaults/v"),
				Name:       new("v"),
				Properties: &armkeyvault.VaultProperties{EnableRbacAuthorization: tc.setting},
			})
			require.NoError(t, err)
			got := res.(*mqlAzureSubscriptionKeyVaultServiceVault).GetRbacAuthorizationEnabled()
			require.NoError(t, got.Error)
			assert.Equal(t, tc.want, got.Data)
		})
	}
}
