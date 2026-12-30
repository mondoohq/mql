// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"testing"

	"github.com/Azure/azure-sdk-for-go/sdk/azcore"
	"github.com/Azure/azure-sdk-for-go/sdk/azcore/to"
	"github.com/Azure/azure-sdk-for-go/sdk/resourcemanager/keyvault/armkeyvault/v2"
	"github.com/Azure/azure-sdk-for-go/sdk/security/keyvault/azcertificates"
	"github.com/Azure/azure-sdk-for-go/sdk/security/keyvault/azkeys"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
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

func TestKeyVaultCertificateLifetimeActionArgs(t *testing.T) {
	const id = "https://vault.vault.azure.net/certificates/cert"

	decode := func(t *testing.T, body string) []*azcertificates.LifetimeAction {
		var p azcertificates.CertificatePolicy
		require.NoError(t, p.UnmarshalJSON([]byte(body)))
		return p.LifetimeActions
	}

	// Synthetic: a policy body in the documented wire shape with an AutoRenew
	// action at 80 percent of the lifetime; no target showed this.
	t.Run("auto-renew by lifetime percentage", func(t *testing.T) {
		args, autoRenew := keyVaultCertificateLifetimeActionArgs(id, decode(t, `{
			"lifetime_actions": [
				{"trigger": {"lifetime_percentage": 80}, "action": {"action_type": "AutoRenew"}}
			]
		}`))
		assert.True(t, autoRenew)
		require.Len(t, args, 1)
		assert.Equal(t, "AutoRenew", args[0]["actionType"].Value)
		assert.Equal(t, int64(80), args[0]["lifetimePercentage"].Value)
		assert.Same(t, llx.NilData, args[0]["daysBeforeExpiry"], "an unset trigger is null, not zero days")
	})

	// Synthetic: a policy that only emails the contacts 30 days before
	// expiry; no target showed this.
	t.Run("email contacts only does not renew", func(t *testing.T) {
		args, autoRenew := keyVaultCertificateLifetimeActionArgs(id, decode(t, `{
			"lifetime_actions": [
				{"trigger": {"days_before_expiry": 30}, "action": {"action_type": "EmailContacts"}}
			]
		}`))
		assert.False(t, autoRenew)
		require.Len(t, args, 1)
		assert.Equal(t, "EmailContacts", args[0]["actionType"].Value)
		assert.Equal(t, int64(30), args[0]["daysBeforeExpiry"].Value)
		assert.Same(t, llx.NilData, args[0]["lifetimePercentage"])
	})

	// Synthetic: a policy with no lifetime actions; no target showed this.
	t.Run("no actions does not renew", func(t *testing.T) {
		args, autoRenew := keyVaultCertificateLifetimeActionArgs(id, decode(t, `{}`))
		assert.False(t, autoRenew)
		assert.Empty(t, args)
	})

	// Synthetic: an action without a type or a trigger, and a nil entry; no
	// target showed this.
	t.Run("action without a type is not a renewal", func(t *testing.T) {
		args, autoRenew := keyVaultCertificateLifetimeActionArgs(id, []*azcertificates.LifetimeAction{nil, {}})
		assert.False(t, autoRenew)
		require.Len(t, args, 1)
		assert.Same(t, llx.NilData, args[0]["actionType"])
		assert.Same(t, llx.NilData, args[0]["daysBeforeExpiry"])
	})

	// Synthetic: two actions of the same type must not share a cache key, or
	// the second reports the first one's trigger; no target showed this.
	t.Run("actions of one type keep distinct ids", func(t *testing.T) {
		args, autoRenew := keyVaultCertificateLifetimeActionArgs(id, decode(t, `{
			"lifetime_actions": [
				{"trigger": {"days_before_expiry": 60}, "action": {"action_type": "EmailContacts"}},
				{"trigger": {"days_before_expiry": 10}, "action": {"action_type": "EmailContacts"}},
				{"trigger": {"days_before_expiry": 5}, "action": {"action_type": "AutoRenew"}}
			]
		}`))
		assert.True(t, autoRenew)
		require.Len(t, args, 3)
		assert.Equal(t, id+"/policy/lifetimeActions/0", args[0]["__id"].Value)
		assert.Equal(t, id+"/policy/lifetimeActions/1", args[1]["__id"].Value)
		assert.Equal(t, int64(10), args[1]["daysBeforeExpiry"].Value)
	})
}

func TestKeyVaultCertificateContactDicts(t *testing.T) {
	// Synthetic: a contacts body in the documented wire shape, one contact
	// with every value and one with an email only; no target showed this.
	var contacts azcertificates.Contacts
	require.NoError(t, contacts.UnmarshalJSON([]byte(`{
		"id": "https://vault.vault.azure.net/certificates/contacts",
		"contacts": [
			{"email": "pki@example.com", "name": "PKI team", "phone": "5550100"},
			{"email": "oncall@example.com"}
		]
	}`)))
	assert.Equal(t, []any{
		map[string]any{"email": "pki@example.com", "name": "PKI team", "phone": "5550100"},
		map[string]any{"email": "oncall@example.com"},
	}, keyVaultCertificateContactDicts(contacts.ContactList))

	// Synthetic: no contacts and a nil entry.
	assert.Empty(t, keyVaultCertificateContactDicts(nil))
	assert.Empty(t, keyVaultCertificateContactDicts([]*azcertificates.Contact{nil}))
}

func TestParseKeyVaultIssuerId(t *testing.T) {
	// Synthetic: issuer IDs follow https://<vault>/certificates/issuers/<name>
	// in the REST reference; no target showed this.
	vaultUrl, name, err := parseKeyVaultIssuerId("https://example.vault.azure.net/certificates/issuers/digicert-prod")
	require.NoError(t, err)
	assert.Equal(t, "https://example.vault.azure.net", vaultUrl)
	assert.Equal(t, "digicert-prod", name)

	// Synthetic: IDs that are not issuers, and a host that is not a vault.
	for _, id := range []string{
		"https://example.vault.azure.net/certificates/tls-ca",
		"https://example.vault.azure.net/certificates/tls-ca/0123456789abcdef",
		"https://example.vault.azure.net/certificates/issuers",
		"https://example.vault.azure.net/secrets/issuers/digicert-prod",
		"https://example.com/certificates/issuers/digicert-prod",
	} {
		_, _, err := parseKeyVaultIssuerId(id)
		assert.Error(t, err, id)
	}
}

func TestKeyVaultCertificateIssuerID(t *testing.T) {
	const certificateID = "https://example.vault.azure.net/certificates/tls-ca"

	// Synthetic: a policy naming an issuer object; no target showed this.
	assert.Equal(t, "https://example.vault.azure.net/certificates/issuers/digicert-prod",
		keyVaultCertificateIssuerID(certificateID, "digicert-prod"))
	// Synthetic: a versioned certificate ID resolves in the same vault.
	assert.Equal(t, "https://example.vault.azure.net/certificates/issuers/digicert-prod",
		keyVaultCertificateIssuerID(certificateID+"/0123456789abcdef", "digicert-prod"))

	// Synthetic: the reserved names and an absent name are no issuer object.
	assert.Empty(t, keyVaultCertificateIssuerID(certificateID, "Self"))
	assert.Empty(t, keyVaultCertificateIssuerID(certificateID, "Unknown"))
	assert.Empty(t, keyVaultCertificateIssuerID(certificateID, ""))
	// Synthetic: a name that would leave the issuers path, and an ID that is
	// not a Key Vault object.
	assert.Empty(t, keyVaultCertificateIssuerID(certificateID, "a/b"))
	assert.Empty(t, keyVaultCertificateIssuerID("https://example.com/certificates/tls-ca", "digicert-prod"))
}

func TestNewKeyVaultIssuerDetail(t *testing.T) {
	// Synthetic: an issuer body in the documented wire shape, with a password
	// the service does not normally return; no target showed this.
	t.Run("full issuer never carries the password", func(t *testing.T) {
		var issuer azcertificates.Issuer
		require.NoError(t, issuer.UnmarshalJSON([]byte(`{
			"id": "https://example.vault.azure.net/certificates/issuers/digicert-prod",
			"provider": "DigiCert",
			"credentials": {"account_id": "acct-1234", "pwd": "hunter2"},
			"org_details": {"id": "org-77", "admin_details": []},
			"attributes": {"enabled": false, "created": 1700000000, "updated": 1700003600}
		}`)))
		require.NotNil(t, issuer.Credentials.Password, "the fixture must carry a password for this case to mean anything")

		detail := newKeyVaultIssuerDetail(issuer)
		assert.Equal(t, "DigiCert", *detail.provider)
		assert.Equal(t, "acct-1234", *detail.accountID)
		assert.Equal(t, "org-77", *detail.organizationID)
		require.NotNil(t, detail.enabled)
		assert.False(t, *detail.enabled)
		require.NotNil(t, detail.createdAt)
		assert.Equal(t, int64(1700000000), detail.createdAt.Unix())
		require.NotNil(t, detail.updatedAt)
		assert.Equal(t, int64(1700003600), detail.updatedAt.Unix())
		assert.NotContains(t, fmt.Sprintf("%+v", *detail), "hunter2")
	})

	// Synthetic: an issuer reporting only its provider. Absent values are
	// null, in particular enabled, which must not read as disabled or enabled.
	t.Run("absent sections are null", func(t *testing.T) {
		detail := newKeyVaultIssuerDetail(azcertificates.Issuer{Provider: to.Ptr("GlobalSign")})
		assert.Equal(t, "GlobalSign", *detail.provider)
		assert.Nil(t, detail.enabled)
		assert.Nil(t, detail.accountID)
		assert.Nil(t, detail.organizationID)
		assert.Nil(t, detail.createdAt)
		assert.Nil(t, detail.updatedAt)
	})
}

func TestKeyVaultIssuerErrorIsFinal(t *testing.T) {
	status := func(code int) error {
		return &azcore.ResponseError{StatusCode: code}
	}

	// Synthetic: the vault answered, and asking again gives the same answer;
	// no target showed this.
	assert.True(t, keyVaultIssuerErrorIsFinal(status(http.StatusNotFound)))
	assert.True(t, keyVaultIssuerErrorIsFinal(status(http.StatusForbidden)))
	assert.True(t, keyVaultIssuerErrorIsFinal(fmt.Errorf("wrapped: %w", status(http.StatusUnauthorized))))
	assert.True(t, keyVaultIssuerErrorIsFinal(errors.New("invalid issuer id")))

	// Synthetic: failures that can pass within a scan are read again; no
	// target showed this.
	assert.False(t, keyVaultIssuerErrorIsFinal(status(http.StatusInternalServerError)))
	assert.False(t, keyVaultIssuerErrorIsFinal(status(http.StatusServiceUnavailable)))
	assert.False(t, keyVaultIssuerErrorIsFinal(status(http.StatusTooManyRequests)))
	assert.False(t, keyVaultIssuerErrorIsFinal(&url.Error{Op: "Get", URL: "https://vault.example", Err: errors.New("connection reset")}))
	assert.False(t, keyVaultIssuerErrorIsFinal(fmt.Errorf("read issuer: %w", context.DeadlineExceeded)))
}

func TestCertificateRecoveryLevelFromBundle(t *testing.T) {
	// Measured: a Key Vault certificate, centralus, 2026-12-30. The certificate
	// list returns no recoveryLevel in attributes; the bundle (certificate
	// show) returns "CustomizedRecoverable+Purgeable".
	listed := &mqlAzureSubscriptionKeyVaultServiceCertificate{
		RecoveryLevel: plugin.TValue[string]{State: plugin.StateIsSet | plugin.StateIsNull},
	}
	leaveCertificateRecoveryLevelToBundle(listed, &azcertificates.CertificateAttributes{})
	assert.False(t, listed.RecoveryLevel.IsSet(), "an absent list value must leave the field to the accessor")

	level := "CustomizedRecoverable+Purgeable"
	bundle := &azcertificates.Certificate{Attributes: &azcertificates.CertificateAttributes{RecoveryLevel: &level}}
	got := certificateBundleRecoveryLevel(bundle)
	if assert.NotNil(t, got) {
		assert.Equal(t, "CustomizedRecoverable+Purgeable", *got)
	}

	// Measured: the version list does return it, and that value is kept.
	version := &mqlAzureSubscriptionKeyVaultServiceCertificate{
		RecoveryLevel: plugin.TValue[string]{Data: "CustomizedRecoverable+Purgeable", State: plugin.StateIsSet},
	}
	leaveCertificateRecoveryLevelToBundle(version, &azcertificates.CertificateAttributes{RecoveryLevel: &level})
	assert.Equal(t, "CustomizedRecoverable+Purgeable", version.RecoveryLevel.Data)
	assert.True(t, version.RecoveryLevel.IsSet())

	// Synthetic: a bundle without attributes reports no level; no target showed this.
	assert.Nil(t, certificateBundleRecoveryLevel(&azcertificates.Certificate{}))
	assert.Nil(t, certificateBundleRecoveryLevel(nil))
}
