// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package connection

import (
	"encoding/json"
	"fmt"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestSplitCIDRs(t *testing.T) {
	// Synthetic: cidr_whitelist is a comma-separated string, possibly empty.
	assert.Equal(t, []string{"10.0.0.0/8", "1.2.3.4/32"}, SplitCIDRs("10.0.0.0/8, 1.2.3.4/32"))
	assert.Equal(t, []string{"10.0.0.0/8"}, SplitCIDRs(" 10.0.0.0/8 ,, "))
	assert.Equal(t, []string{}, SplitCIDRs(""))
}

func decodeAuthMethod(t *testing.T, data string) AuthMethod {
	t.Helper()
	var am AuthMethod
	require.NoError(t, json.Unmarshal([]byte(data), &am))
	return am
}

func TestAuthMethodDecode(t *testing.T) {
	// Synthetic: from https://github.com/akeylesslabs/akeyless-go/blob/master/docs/AuthMethod.md
	// and AuthMethodAccessInfo.md
	am := decodeAuthMethod(t, `{
	  "auth_method_id": 5, "auth_method_name": "/k8s", "auth_method_access_id": "p-k8s",
	  "delete_protection": false,
	  "access_info": {
	    "rules_type": "k8s", "access_expires": 0, "cidr_whitelist": "10.0.0.0/8",
	    "jwt_ttl": 30, "force_sub_claims": false,
	    "k8s_access_rules": {"alg": "RS256", "audience": "akeyless", "pub_key": "SECRET",
	      "bound_namespaces": ["prod"], "bound_service_account_names": ["app"]}
	  },
	  "auth_method_roles_assoc": [{"assoc_id": "a1", "role_name": "/r",
	    "auth_method_sub_claims": {"ns": ["prod"]}, "is_sub_claims_case_sensitive": false}]
	}`)
	require.NotNil(t, am.ID)
	assert.Equal(t, int64(5), *am.ID)
	assert.Equal(t, "p-k8s", am.AccessID)
	require.NotNil(t, am.DeleteProtection)
	assert.False(t, *am.DeleteProtection)
	require.NotNil(t, am.AccessInfo)
	assert.Equal(t, "k8s", am.AccessInfo.RulesType)
	assert.Equal(t, int64(30), *am.AccessInfo.JwtTTL)
	assert.Equal(t, "10.0.0.0/8", am.AccessInfo.CidrWhitelist)
	require.Len(t, am.RoleAssociations, 1)
	assert.Equal(t, map[string][]string{"ns": {"prod"}}, am.RoleAssociations[0].AuthMethodSubClaims)
	assert.False(t, *am.RoleAssociations[0].IsSubClaimsCaseSensitive)

	rules, err := am.AccessInfo.AccessRules()
	require.NoError(t, err)
	assert.Equal(t, map[string]any{
		"alg":                         "RS256",
		"audience":                    "akeyless",
		"bound_namespaces":            []any{"prod"},
		"bound_service_account_names": []any{"app"},
	}, rules)
}

func TestAccessRulesDropSecrets(t *testing.T) {
	// Synthetic: blocks that carry secrets, from the access-rules models of
	// https://github.com/akeylesslabs/akeyless-go/tree/master/docs
	// (OIDCAccessRules, EmailPassAccessRules, GCPAccessRules, OAuth2AccessRules).
	cases := map[string]string{
		"oidc":   `{"oidc_access_rules": {"issuer": "i", "client_secret": "s"}}`,
		"email":  `{"email_pass_access_rules": {"mfa_type": "totp", "hash_pass": "s", "enc_email_with_shared_key": "s", "email": "a@b"}}`,
		"gcp":    `{"gcp_access_rules": {"type": "iam", "service_account": "s", "bound_projects": ["p"]}}`,
		"oauth2": `{"oauth2_access_rules": {"issuer": "i", "jwks_json_data": "s", "certificate": "s"}}`,
	}
	for name, data := range cases {
		var info AuthMethodAccessInfo
		require.NoError(t, json.Unmarshal([]byte(data), &info), name)
		rules, err := info.AccessRules()
		require.NoError(t, err, name)
		for _, v := range rules {
			assert.NotEqual(t, "s", v, "%s exposes a secret", name)
		}
		assert.NotEmpty(t, rules, name)
	}
}

func TestAccessRulesAbsent(t *testing.T) {
	// Synthetic: no rules block, a null block and an empty block all give nil.
	for _, data := range []string{`{"rules_type": "api_key"}`, `{"saml_access_rules": null}`, `{"cert_access_rules": {}}`} {
		var info AuthMethodAccessInfo
		require.NoError(t, json.Unmarshal([]byte(data), &info))
		rules, err := info.AccessRules()
		require.NoError(t, err)
		assert.Nil(t, rules, data)
	}
	var none *AuthMethodAccessInfo
	rules, err := none.AccessRules()
	require.NoError(t, err)
	assert.Nil(t, rules)
}

func TestItemDecode(t *testing.T) {
	// Synthetic: from https://github.com/akeylesslabs/akeyless-go/blob/master/docs/Item.md
	var it Item
	require.NoError(t, json.Unmarshal([]byte(`{
	  "item_id": 9, "item_name": "/s", "item_type": "STATIC_SECRET", "item_sub_type": "generic",
	  "delete_protection": true, "protection_key_name": "/k", "auto_rotate": false,
	  "last_rotation_date": "0001-01-01T00:00:00Z", "item_tags": ["a"],
	  "item_general_info": {"rotated_secret_details": null}
	}`), &it))
	assert.Equal(t, int64(9), *it.ID)
	assert.Equal(t, "generic", it.SubType)
	assert.True(t, *it.DeleteProtection)
	assert.False(t, *it.AutoRotate)
	assert.Equal(t, "/k", it.ProtectionKeyName)
	require.NotNil(t, it.LastRotationDate)
	assert.True(t, it.LastRotationDate.IsZero())
	assert.Nil(t, it.RotationInterval)
	assert.Nil(t, it.GeneralInfo.RotatedSecretDetails)
}

func TestAccountSettingsDecode(t *testing.T) {
	// Synthetic: from https://github.com/akeylesslabs/akeyless-go/blob/master/docs/AccountObjectVersionSettingsOutput.md;
	// default-versioning is the one key spelled with a dash.
	var s AccountSettings
	require.NoError(t, json.Unmarshal([]byte(`{"object_version_settings": {"default-versioning": true, "force_new_versions": true}}`), &s))
	require.NotNil(t, s.ObjectVersionSettings.DefaultVersioning)
	assert.True(t, *s.ObjectVersionSettings.DefaultVersioning)
	assert.True(t, *s.ObjectVersionSettings.ForceNewVersions)
	assert.Nil(t, s.GeneralSettings)
}

func TestAccessRulesSeveralBlocks(t *testing.T) {
	// Synthetic: no documented answer carries two blocks; if one does, the
	// block named after rules_type wins, and otherwise the choice is stable.
	var info AuthMethodAccessInfo
	require.NoError(t, json.Unmarshal([]byte(`{"rules_type": "oidc",
	  "saml_access_rules": {"issuer": "saml"}, "oidc_access_rules": {"issuer": "oidc"}}`), &info))
	for i := 0; i < 20; i++ {
		rules, err := info.AccessRules()
		require.NoError(t, err)
		assert.Equal(t, "oidc", rules["issuer"])
	}

	info = AuthMethodAccessInfo{}
	require.NoError(t, json.Unmarshal([]byte(`{"rules_type": "other",
	  "saml_access_rules": {"issuer": "saml"}, "cert_access_rules": {"issuer": "cert"}}`), &info))
	for i := 0; i < 20; i++ {
		rules, err := info.AccessRules()
		require.NoError(t, err)
		assert.Equal(t, "cert", rules["issuer"])
	}
}

func TestRoleRulesAdminDecode(t *testing.T) {
	// Synthetic: from https://github.com/akeylesslabs/akeyless-go/blob/master/docs/Rules.md.
	// An absent admin flag stays nil, so akeyless.role.admin reads null.
	var r Role
	require.NoError(t, json.Unmarshal([]byte(`{"role_name": "/a", "rules": {"admin": false, "path_rules": []}}`), &r))
	require.NotNil(t, r.Rules.Admin)
	assert.False(t, *r.Rules.Admin)
	var absent Role
	require.NoError(t, json.Unmarshal([]byte(`{"role_name": "/b", "rules": {"path_rules": []}}`), &absent))
	assert.Nil(t, absent.Rules.Admin)
}

func TestAccessInfoKeepsNoSecret(t *testing.T) {
	// Synthetic: the decoded access info holds nothing of a secret-bearing
	// block beyond the allowed keys, in any field.
	var info AuthMethodAccessInfo
	require.NoError(t, json.Unmarshal([]byte(`{"rules_type": "oidc",
	  "oidc_access_rules": {"issuer": "i", "client_secret": "do-not-expose"},
	  "saml_access_rules": {"idp_metadata_xml_data": "do-not-expose"}}`), &info))
	assert.NotContains(t, fmt.Sprintf("%#v", info), "do-not-expose")
	rules, err := info.AccessRules()
	require.NoError(t, err)
	assert.Equal(t, map[string]any{"issuer": "i"}, rules)
}

func TestAccessRulesMalformedBlock(t *testing.T) {
	// Synthetic: a block that is not an object is an error on the rules
	// only; the rest of the access info still decodes.
	var info AuthMethodAccessInfo
	require.NoError(t, json.Unmarshal([]byte(`{"rules_type": "cert", "jwt_ttl": 5, "cert_access_rules": "x"}`), &info))
	assert.Equal(t, int64(5), *info.JwtTTL)
	_, err := info.AccessRules()
	require.Error(t, err)
}
