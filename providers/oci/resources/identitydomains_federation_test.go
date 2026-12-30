// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"encoding/json"
	"testing"

	"github.com/oracle/oci-go-sdk/v65/identitydomains"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
)

func TestOciIdentityProviderArgs(t *testing.T) {
	provider := &identitydomains.IdentityProvider{
		Id:                                new("idp-1"),
		PartnerName:                       new("Corporate Entra ID"),
		Enabled:                           new(true),
		Type:                              identitydomains.IdentityProviderTypeSaml,
		PartnerProviderId:                 new("https://sts.windows.net/tenant/"),
		SignatureHashAlgorithm:            identitydomains.IdentityProviderSignatureHashAlgorithm1,
		JitUserProvEnabled:                new(true),
		JitUserProvCreateUserEnabled:      new(true),
		JitUserProvGroupAssignmentMethod:  identitydomains.IdentityProviderJitUserProvGroupAssignmentMethodMerge,
		SigningCertificate:                new("MIIC-signing-cert"),
		Metadata:                          new("<EntityDescriptor/>"),
		JitUserProvGroupSAMLAttributeName: new("groups"),
		UrnIetfParamsScimSchemasOracleIdcsExtensionSocialIdentityProvider: &identitydomains.ExtensionSocialIdentityProvider{
			ConsumerKey:    new("client-id"),
			ConsumerSecret: new("s3cr3t-consumer-value"),
		},
	}

	args := ociIdentityProviderArgs("domain-1", provider)

	t.Run("fields are mapped from the provider", func(t *testing.T) {
		assert.Equal(t, "domain-1/identityProvider/idp-1", args["__id"].Value)
		assert.Equal(t, "Corporate Entra ID", args["name"].Value)
		assert.Equal(t, "SAML", args["type"].Value)
		assert.Equal(t, "SHA-1", args["signatureHashAlgorithm"].Value)
		assert.Equal(t, true, args["jitUserProvCreateUserEnabled"].Value)
		assert.Equal(t, "Merge", args["jitUserProvGroupAssignmentMethod"].Value)
	})

	t.Run("an unset flag is null, not false", func(t *testing.T) {
		assert.Nil(t, args["requiresEncryptedAssertion"].Value)
		assert.Nil(t, args["jitUserProvGroupAssertionAttributeEnabled"].Value)
	})

	t.Run("the social provider's client secret is not emitted", func(t *testing.T) {
		serialized, err := json.Marshal(argValues(args))
		require.NoError(t, err)
		assert.NotContains(t, string(serialized), "s3cr3t-consumer-value")
		assert.NotContains(t, string(serialized), "MIIC-signing-cert")
	})
}

// argValues extracts the values a resource would be created with, which is
// what ends up in scan results.
func argValues(args map[string]*llx.RawData) map[string]any {
	out := make(map[string]any, len(args))
	for k, v := range args {
		out[k] = v.Value
	}
	return out
}

func TestOciSettingBoolAndInt(t *testing.T) {
	signingCert := func(s *identitydomains.Setting) *bool { return s.SigningCertPublicAccess }
	retention := func(s *identitydomains.Setting) *int { return s.AuditEventRetentionPeriod }

	t.Run("no settings record reads null", func(t *testing.T) {
		var b plugin.TValue[bool]
		assert.False(t, ociSettingBool(nil, &b, signingCert))
		assert.True(t, b.IsNull())

		var i plugin.TValue[int64]
		assert.Zero(t, ociSettingInt(nil, &i, retention))
		assert.True(t, i.IsNull())
	})

	t.Run("an unset value reads null", func(t *testing.T) {
		var b plugin.TValue[bool]
		ociSettingBool(&identitydomains.Setting{}, &b, signingCert)
		assert.True(t, b.IsNull())

		var i plugin.TValue[int64]
		ociSettingInt(&identitydomains.Setting{}, &i, retention)
		assert.True(t, i.IsNull())
	})

	t.Run("a set value is reported", func(t *testing.T) {
		setting := &identitydomains.Setting{
			SigningCertPublicAccess:   new(true),
			AuditEventRetentionPeriod: new(90),
		}
		var b plugin.TValue[bool]
		assert.True(t, ociSettingBool(setting, &b, signingCert))
		assert.False(t, b.IsNull())

		var i plugin.TValue[int64]
		assert.Equal(t, int64(90), ociSettingInt(setting, &i, retention))
		assert.False(t, i.IsNull())
	})
}

func TestOciIdpGroupMappings(t *testing.T) {
	// Synthetic: an identity provider listing shaped after the SCIM schema of
	// IdentityProvider, decoded by the SDK. It maps two asserted groups to
	// domain groups, repeats one pair, and holds one entry naming neither
	// side. No target showed this.
	var provider identitydomains.IdentityProvider
	require.NoError(t, json.Unmarshal([]byte(`{
		"id": "idp-1",
		"jitUserProvGroupMappings": [
			{"idpGroup": "entra-cloud-admins", "value": "grp-admins", "$ref": "https://idcs.example/admin/v1/Groups/grp-admins"},
			{"idpGroup": "entra-auditors", "value": "grp-auditors", "$ref": "https://idcs.example/admin/v1/Groups/grp-auditors"},
			{"idpGroup": "entra-cloud-admins", "value": "grp-admins", "$ref": "https://idcs.example/admin/v1/Groups/grp-admins"},
			{}
		]
	}`), &provider))
	require.Len(t, provider.JitUserProvGroupMappings, 4)

	mappings := ociIdpGroupMappings("domain-1", "idp-1", provider.JitUserProvGroupMappings)

	assert.Equal(t, []ociIdpGroupMapping{
		{
			key:      "domain-1/identityProvider/idp-1/groupMapping/grp-admins/entra-cloud-admins",
			idpGroup: "entra-cloud-admins",
			groupID:  "grp-admins",
		},
		{
			key:      "domain-1/identityProvider/idp-1/groupMapping/grp-auditors/entra-auditors",
			idpGroup: "entra-auditors",
			groupID:  "grp-auditors",
		},
	}, mappings)

	t.Run("one asserted group mapped to two domain groups keeps both", func(t *testing.T) {
		// Synthetic: the same asserted group granting two memberships; no
		// target showed this.
		fanOut := ociIdpGroupMappings("domain-1", "idp-1", []identitydomains.IdentityProviderJitUserProvGroupMappings{
			{IdpGroup: new("entra-ops"), Value: new("grp-a")},
			{IdpGroup: new("entra-ops"), Value: new("grp-b")},
		})
		require.Len(t, fanOut, 2)
		assert.NotEqual(t, fanOut[0].key, fanOut[1].key)
	})

	t.Run("the same pair on two providers has two keys", func(t *testing.T) {
		// Synthetic: two providers of one domain mapping the same pair; no
		// target showed this.
		pair := []identitydomains.IdentityProviderJitUserProvGroupMappings{
			{IdpGroup: new("entra-ops"), Value: new("grp-a")},
		}
		first := ociIdpGroupMappings("domain-1", "idp-1", pair)
		second := ociIdpGroupMappings("domain-1", "idp-2", pair)
		assert.NotEqual(t, first[0].key, second[0].key)
	})

	t.Run("a provider without mappings has an empty list", func(t *testing.T) {
		// Synthetic: jitUserProvGroupMappings absent; no target showed this.
		assert.Empty(t, ociIdpGroupMappings("domain-1", "idp-1", nil))
	})
}
