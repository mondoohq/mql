// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"encoding/json"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
)

// Exchange domain collections (e.g. AllowedSenderDomains on hosted content
// filter policies, Domains on sharing policies) are MultiValuedProperty<...>
// values. Depending on the cmdlet and ConvertTo-Json serialization each entry
// is emitted as a bare string or as an object with a "Domain" field, and a
// single-element collection may be a scalar rather than an array. Decoding any
// of these into exchangeDomainList must succeed and normalize to []string.
func TestExchangeDomainList_UnmarshalJSON(t *testing.T) {
	tests := []struct {
		name string
		in   string
		want []string
	}{
		{"null", `null`, nil},
		{"empty array", `[]`, []string{}},
		{"string array", `["contoso.com","fabrikam.com"]`, []string{"contoso.com", "fabrikam.com"}},
		{"single string", `"contoso.com"`, []string{"contoso.com"}},
		{
			"object array",
			`[{"Domain":"contoso.com","IncludeSubDomains":false},{"Domain":"fabrikam.com"}]`,
			[]string{"contoso.com", "fabrikam.com"},
		},
		{"single object", `{"Domain":"contoso.com","IncludeSubDomains":true}`, []string{"contoso.com"}},
		{"object without domain", `[{"Foo":"bar"}]`, []string{}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			var got exchangeDomainList
			require.NoError(t, json.Unmarshal([]byte(tc.in), &got))
			assert.Equal(t, tc.want, []string(got))
		})
	}
}

// Regression: a hosted content filter policy whose AllowedSenderDomains is an
// array of SmtpDomainWithSubdomains objects previously aborted the whole
// resource with "cannot unmarshal object ... of type string".
func TestExchangeHostedContentFilterPolicy_ObjectAllowedSenderDomains(t *testing.T) {
	raw := `{
		"Identity": "Default",
		"Name": "Default",
		"AllowedSenderDomains": [{"Domain":"contoso.com","IncludeSubDomains":false}],
		"BlockedSenderDomains": []
	}`
	var p ExchangeHostedContentFilterPolicy
	require.NoError(t, json.Unmarshal([]byte(raw), &p))
	assert.Equal(t, []string{"contoso.com"}, []string(p.AllowedSenderDomains))
	assert.Empty(t, []string(p.BlockedSenderDomains))
}

// Regression: sharing policy Domains are SharingPolicyDomain objects and must
// decode without aborting the resource.
func TestExchangeSharingPolicy_ObjectDomains(t *testing.T) {
	raw := `{
		"Identity": "Default Sharing Policy",
		"Name": "Default Sharing Policy",
		"Enabled": true,
		"Default": true,
		"Domains": [{"Domain":"contoso.com","DomainType":"CalendarSharingFreeBusySimple"}]
	}`
	var p ExchangeSharingPolicy
	require.NoError(t, json.Unmarshal([]byte(raw), &p))
	assert.Equal(t, []string{"contoso.com"}, []string(p.Domains))
}

// Get-QuarantinePolicy (both the Exchange admin REST endpoint and the
// ExchangeOnlineManagement module) no longer returns
// EndUserQuarantinePermissionsValue; the permissions arrive only as the
// EndUserQuarantinePermissions string. These payloads mirror live output.
func TestQuarantinePolicyPermissions(t *testing.T) {
	raw := []any{}
	require.NoError(t, json.Unmarshal([]byte(`[
		{"Identity": "org\\DefaultFullAccessPolicy", "Name": "DefaultFullAccessPolicy", "ESNEnabled": false,
		 "EndUserQuarantinePermissions": "[PermissionToBlockSender: False\r\nPermissionToDelete: True\r\nPermissionToDownload: True\r\nPermissionToPreview: True\r\nPermissionToRelease: True\r\nPermissionToRequestRelease: False\r\nPermissionToViewHeader: False\r\nPermissionToAllowSender: True]"},
		{"Identity": "org\\AdminOnlyAccessPolicy", "Name": "AdminOnlyAccessPolicy", "ESNEnabled": false,
		 "EndUserQuarantinePermissions": "[PermissionToBlockSender: False\r\nPermissionToDelete: False\r\nPermissionToDownload: False\r\nPermissionToPreview: False\r\nPermissionToRelease: False\r\nPermissionToRequestRelease: False\r\nPermissionToViewHeader: False\r\nPermissionToAllowSender: False]"},
		{"Identity": "org\\Limited", "Name": "Limited", "ESNEnabled": true,
		 "EndUserQuarantinePermissions": "[PermissionToBlockSender: True\r\nPermissionToDelete: True\r\nPermissionToDownload: False\r\nPermissionToPreview: True\r\nPermissionToRelease: False\r\nPermissionToRequestRelease: True\r\nPermissionToViewHeader: True\r\nPermissionToAllowSender: False]"},
		{"Identity": "org\\Legacy", "Name": "Legacy", "EndUserQuarantinePermissionsValue": 43},
		{"Identity": "org\\Absent", "Name": "Absent"}
	]`), &raw))
	policies, err := decodeExchangeList[ExchangeQuarantinePolicy](raw)
	require.NoError(t, err)
	require.Len(t, policies, 5)

	type want struct {
		mask  int64
		flags map[string]bool
	}
	cases := []want{
		{103, map[string]bool{ // Delete+Preview+Release+AllowSender+Download
			"permissionToViewHeader": false, "permissionToDownload": true, "permissionToAllowSender": true,
			"permissionToBlockSender": false, "permissionToRequestRelease": false, "permissionToRelease": true,
			"permissionToPreview": true, "permissionToDelete": true,
		}},
		{0, map[string]bool{
			"permissionToViewHeader": false, "permissionToDownload": false, "permissionToAllowSender": false,
			"permissionToBlockSender": false, "permissionToRequestRelease": false, "permissionToRelease": false,
			"permissionToPreview": false, "permissionToDelete": false,
		}},
		{155, map[string]bool{ // ViewHeader+BlockSender+RequestRelease+Preview+Delete
			"permissionToViewHeader": true, "permissionToDownload": false, "permissionToAllowSender": false,
			"permissionToBlockSender": true, "permissionToRequestRelease": true, "permissionToRelease": false,
			"permissionToPreview": true, "permissionToDelete": true,
		}},
		{43, map[string]bool{ // documented Limited access preset, from the value alone
			"permissionToViewHeader": false, "permissionToDownload": false, "permissionToAllowSender": true,
			"permissionToBlockSender": false, "permissionToRequestRelease": true, "permissionToRelease": false,
			"permissionToPreview": true, "permissionToDelete": true,
		}},
	}
	for i, w := range cases {
		mask, flags := quarantinePolicyPermissions(policies[i])
		require.NotNil(t, mask, policies[i].Name)
		assert.Equal(t, w.mask, *mask, policies[i].Name)
		require.Len(t, flags, 8, policies[i].Name)
		for field, granted := range w.flags {
			require.NotNil(t, flags[field], "%s %s", policies[i].Name, field)
			assert.Equal(t, granted, *flags[field], "%s %s", policies[i].Name, field)
		}
	}

	// Neither the value nor the string: null, not 0.
	mask, flags := quarantinePolicyPermissions(policies[4])
	assert.Nil(t, mask)
	require.Len(t, flags, 8)
	for field, v := range flags {
		assert.Nil(t, v, field)
	}
}

func TestParseQuarantinePermissions_Malformed(t *testing.T) {
	assert.Empty(t, parseQuarantinePermissions(""))
	assert.Empty(t, parseQuarantinePermissions("[]"))
	assert.Equal(t, map[string]bool{"PermissionToDelete": true},
		parseQuarantinePermissions("PermissionToDelete: True\nPermissionToPreview: maybe\ngarbage"))
}

func TestDkimSigningConfigArgs(t *testing.T) {
	t.Run("full record", func(t *testing.T) {
		// Synthetic: property names and values follow the Get-DkimSigningConfig
		// output documented by Microsoft; the test tenant has no DKIM
		// signing configuration to measure.
		raw := []any{map[string]any{
			"Identity":                   "contoso.com",
			"Domain":                     "contoso.com",
			"Enabled":                    true,
			"Status":                     "Valid",
			"Selector1KeySize":           2048,
			"Selector2KeySize":           1024,
			"Selector1CNAME":             "selector1-contoso-com._domainkey.contoso.n-v1.dkim.mail.microsoft",
			"Selector2CNAME":             "selector2-contoso-com._domainkey.contoso.n-v1.dkim.mail.microsoft",
			"Algorithm":                  "RsaSHA256",
			"BodyCanonicalization":       "Relaxed",
			"HeaderCanonicalization":     "Simple",
			"KeyCreationTime":            "2024-03-01T10:00:00Z",
			"RotateOnDate":               "/Date(1717200000000)/",
			"SelectorBeforeRotateOnDate": "selector2",
			"SelectorAfterRotateOnDate":  "selector1",
			"LastChecked":                "2024-06-02T08:30:00+00:00",
		}}
		configs, err := decodeExchangeList[ExchangeDkimSigningConfig](raw)
		require.NoError(t, err)
		require.Len(t, configs, 1)
		args := dkimSigningConfigArgs(configs[0])

		assert.Equal(t, int64(2048), args["selector1KeySize"].Value)
		assert.Equal(t, int64(1024), args["selector2KeySize"].Value)
		assert.Equal(t, "selector1-contoso-com._domainkey.contoso.n-v1.dkim.mail.microsoft", args["selector1Cname"].Value)
		assert.Equal(t, "selector2-contoso-com._domainkey.contoso.n-v1.dkim.mail.microsoft", args["selector2Cname"].Value)
		assert.Equal(t, "RsaSHA256", args["algorithm"].Value)
		assert.Equal(t, "Relaxed", args["bodyCanonicalization"].Value)
		assert.Equal(t, "Simple", args["headerCanonicalization"].Value)
		assert.Equal(t, "selector2", args["selectorBeforeRotateOnDate"].Value)
		assert.Equal(t, "selector1", args["selectorAfterRotateOnDate"].Value)
		assert.Equal(t, time.Date(2024, 3, 1, 10, 0, 0, 0, time.UTC), args["keyCreationTime"].Value.(*time.Time).UTC())
		assert.Equal(t, time.Date(2024, 6, 1, 0, 0, 0, 0, time.UTC), args["rotateOnDate"].Value.(*time.Time).UTC())
		assert.Equal(t, time.Date(2024, 6, 2, 8, 30, 0, 0, time.UTC), args["lastChecked"].Value.(*time.Time).UTC())
		assert.Equal(t, true, args["enabled"].Value)
		assert.Equal(t, "Valid", args["status"].Value)
	})

	t.Run("absent and odd shapes read as null", func(t *testing.T) {
		// Synthetic: an enum serialized as its number, a key size as a
		// string, and absent dates; no target showed this.
		raw := []any{map[string]any{
			"Identity":         "fabrikam.com",
			"Domain":           "fabrikam.com",
			"Selector1KeySize": "2048",
			"Selector2KeySize": nil,
			"Algorithm":        1,
			"KeyCreationTime":  nil,
			"RotateOnDate":     "not a date",
		}}
		configs, err := decodeExchangeList[ExchangeDkimSigningConfig](raw)
		require.NoError(t, err)
		require.Len(t, configs, 1)
		args := dkimSigningConfigArgs(configs[0])

		assert.Equal(t, int64(2048), args["selector1KeySize"].Value)
		assert.Nil(t, args["selector2KeySize"].Value)
		assert.Nil(t, args["algorithm"].Value)
		assert.Nil(t, args["selector1Cname"].Value)
		assert.Nil(t, args["keyCreationTime"].Value)
		assert.Nil(t, args["rotateOnDate"].Value)
		assert.Nil(t, args["lastChecked"].Value)
	})
}

// --- Safe Links and Safe Attachments rules ---

// Synthetic: a Get-SafeLinksRule row in the documented PascalCase shape, with
// a single-valued condition serialized as a bare string, an empty and a null
// multi-valued property, and the policy reference as a plain name. The test
// tenant has no custom Safe Links policy, so no live row was available.
const safeLinksRuleRowJSON = `{
  "Identity": "Finance Safe Links",
  "Name": "Finance Safe Links",
  "State": "Disabled",
  "Priority": 2,
  "SafeLinksPolicy": "Finance Safe Links",
  "SentTo": null,
  "SentToMemberOf": ["finance@contoso.com"],
  "RecipientDomainIs": "contoso.com",
  "ExceptIfSentTo": [],
  "ExceptIfSentToMemberOf": null,
  "ExceptIfRecipientDomainIs": ["fabrikam.com", "tailspin.com"],
  "Comments": "finance only",
  "WhenChanged": "2026-12-01T08:09:10Z"
}`

func TestExchangeRuleFields(t *testing.T) {
	var row map[string]any
	require.NoError(t, json.Unmarshal([]byte(safeLinksRuleRowJSON), &row))

	fields, policyName := exchangeRuleFields(row, "safeLinksRule", "SafeLinksPolicy")

	assert.Equal(t, "Finance Safe Links", policyName)
	assert.Equal(t, "safeLinksRule-Finance Safe Links", fields["__id"].Value)
	assert.Equal(t, "Finance Safe Links", fields["identity"].Value)
	assert.Equal(t, "Finance Safe Links", fields["name"].Value)
	assert.Equal(t, "Disabled", fields["state"].Value)
	assert.Equal(t, int64(2), fields["priority"].Value)
	assert.Equal(t, []any{}, fields["sentTo"].Value, "a null list reads empty")
	assert.Equal(t, []any{"finance@contoso.com"}, fields["sentToMemberOf"].Value)
	assert.Equal(t, []any{"contoso.com"}, fields["recipientDomainIs"].Value, "a bare string is a one-element list")
	assert.Equal(t, []any{}, fields["exceptIfSentTo"].Value)
	assert.Equal(t, []any{}, fields["exceptIfSentToMemberOf"].Value)
	assert.Equal(t, []any{"fabrikam.com", "tailspin.com"}, fields["exceptIfRecipientDomainIs"].Value)
	assert.Equal(t, "finance only", fields["comment"].Value)
	assert.Equal(t, time.Date(2026, 12, 1, 8, 9, 10, 0, time.UTC), fields["whenChanged"].Value.(*time.Time).UTC())

	// Synthetic: the two rule kinds may carry the same name, and each kind is
	// its own resource, so the ids must still differ.
	attachment, _ := exchangeRuleFields(row, "safeAttachmentRule", "SafeAttachmentPolicy")
	assert.NotEqual(t, fields["__id"].Value, attachment["__id"].Value)
}

func TestExchangeRuleFieldsAbsentValues(t *testing.T) {
	// Synthetic: a row without identity, timestamp, or policy reference.
	row := map[string]any{"Name": "Only a name"}
	fields, policyName := exchangeRuleFields(row, "safeLinksRule", "SafeLinksPolicy")

	assert.Equal(t, "safeLinksRule-Only a name", fields["__id"].Value, "the name keys a row without identity")
	assert.Equal(t, "", fields["identity"].Value)
	assert.Equal(t, "", policyName)
	assert.Nil(t, fields["whenChanged"].Value, "an absent timestamp is null, not year 1")
}

func TestExchangeRuleState(t *testing.T) {
	tests := []struct {
		name string
		in   any
		want string
	}{
		{"enabled by name", "Enabled", "Enabled"},
		{"disabled by name", "Disabled", "Disabled"},
		{"enabled as enum value", float64(0), "Enabled"},
		{"disabled as enum value", float64(1), "Disabled"},
		{"unknown enum value", float64(7), ""},
		{"absent", nil, ""},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			m := map[string]any{}
			if tc.in != nil {
				m["State"] = tc.in
			}
			assert.Equal(t, tc.want, exchangeRuleState(m))
		})
	}
}

func TestExchangeRefName(t *testing.T) {
	assert.Equal(t, "p1", exchangeRefName(map[string]any{"P": "p1"}, "P"))
	assert.Equal(t, "p1", exchangeRefName(map[string]any{"P": map[string]any{"Name": "p1", "Identity": "id1"}}, "P"))
	assert.Equal(t, "id1", exchangeRefName(map[string]any{"P": map[string]any{"Identity": "id1"}}, "P"))
	assert.Equal(t, "", exchangeRefName(map[string]any{}, "P"))
}

func TestExchangeNameMatches(t *testing.T) {
	assert.True(t, exchangeNameMatches("finance safe links", "Finance Safe Links", ""))
	assert.True(t, exchangeNameMatches("id-1", "other", "ID-1"))
	assert.False(t, exchangeNameMatches("Finance", "Finance Safe Links", "Finance Safe Links"))
	assert.False(t, exchangeNameMatches("", "", ""), "an empty reference names no policy")
}

// Synthetic: two custom Safe Links policies, one applied by a rule and one
// with no rule, resolved in both directions.
func TestSafeLinksRulePolicyReferences(t *testing.T) {
	runtime := plugin.NewRuntime(nil, nil, false, CreateResource, NewResource, GetData, SetData, nil)
	exchange := &mqlMs365Exchangeonline{MqlRuntime: runtime}
	exchange.fetched = true

	policies, err := convertSafeLinksPolicies(exchange, []any{
		map[string]any{"Identity": "Finance Safe Links", "Name": "Finance Safe Links"},
		map[string]any{"Identity": "Unused Safe Links", "Name": "Unused Safe Links"},
	})
	require.NoError(t, err)
	exchange.SafeLinksPolicies = plugin.TValue[[]any]{Data: policies, State: plugin.StateIsSet}

	var row map[string]any
	require.NoError(t, json.Unmarshal([]byte(safeLinksRuleRowJSON), &row))
	rules, err := convertSafeLinksRules(exchange, []any{row})
	require.NoError(t, err)
	require.Len(t, rules, 1)
	exchange.SafeLinksRules = plugin.TValue[[]any]{Data: rules, State: plugin.StateIsSet}

	rule := rules[0].(*mqlMs365ExchangeonlineSafeLinksRule)
	policy, err := rule.safeLinksPolicy()
	require.NoError(t, err)
	require.NotNil(t, policy)
	assert.Equal(t, "Finance Safe Links", policy.Name.Data)

	applied := policies[0].(*mqlMs365ExchangeonlineSafeLinksPolicyEntry)
	got, err := applied.rule()
	require.NoError(t, err)
	assert.Same(t, rule, got)

	unused := policies[1].(*mqlMs365ExchangeonlineSafeLinksPolicyEntry)
	got, err = unused.rule()
	require.NoError(t, err)
	assert.Nil(t, got)
	assert.True(t, unused.Rule.State&plugin.StateIsNull != 0, "a policy no rule applies reads null")
}

// Synthetic: a Safe Attachments rule whose policy is not in the policy list
// (for example a policy deleted after the rule was read) reads null.
func TestSafeAttachmentRuleMissingPolicy(t *testing.T) {
	runtime := plugin.NewRuntime(nil, nil, false, CreateResource, NewResource, GetData, SetData, nil)
	exchange := &mqlMs365Exchangeonline{MqlRuntime: runtime}
	exchange.fetched = true

	policies, err := convertSafeAttachmentPolicies(exchange, []any{
		map[string]any{"Identity": "Built-In Protection Policy", "Name": "Built-In Protection Policy"},
	})
	require.NoError(t, err)
	exchange.SafeAttachmentPolicies = plugin.TValue[[]any]{Data: policies, State: plugin.StateIsSet}

	rules, err := convertSafeAttachmentRules(exchange, []any{
		map[string]any{"Name": "Gone", "State": "Enabled", "SafeAttachmentPolicy": "Deleted policy"},
		map[string]any{"Name": "Applies built-in", "State": "Enabled", "SafeAttachmentPolicy": "built-in protection policy"},
	})
	require.NoError(t, err)
	require.Len(t, rules, 2)
	exchange.SafeAttachmentRules = plugin.TValue[[]any]{Data: rules, State: plugin.StateIsSet}

	gone := rules[0].(*mqlMs365ExchangeonlineSafeAttachmentRule)
	policy, err := gone.safeAttachmentPolicy()
	require.NoError(t, err)
	assert.Nil(t, policy)
	assert.True(t, gone.SafeAttachmentPolicy.State&plugin.StateIsNull != 0)

	applies := rules[1].(*mqlMs365ExchangeonlineSafeAttachmentRule)
	policy, err = applies.safeAttachmentPolicy()
	require.NoError(t, err)
	require.NotNil(t, policy)
	assert.Equal(t, "Built-In Protection Policy", policy.Name.Data)

	builtIn := policies[0].(*mqlMs365ExchangeonlineSafeAttachmentPolicyEntry)
	got, err := builtIn.rule()
	require.NoError(t, err)
	assert.Same(t, applies, got)
}

// --- Anti-phishing policies and rules ---

func TestExchangeStringList(t *testing.T) {
	// Synthetic: the shapes a multi-valued property serializes to.
	assert.Equal(t, []any{"a.com", "b.com"}, exchangeStringList([]any{"a.com", "b.com"}).Value)
	assert.Equal(t, []any{"a.com"}, exchangeStringList("a.com").Value, "one value can arrive as a bare string")
	assert.Equal(t, []any{}, exchangeStringList([]any{}).Value)
	assert.Nil(t, exchangeStringList(nil).Value, "a property that was not returned is null, not empty")
}

func TestExchangeProtectedUsers(t *testing.T) {
	// Synthetic: the "display name;email address" form that the
	// Set-AntiPhishPolicy reference documents.
	assert.Equal(t, map[string]any{
		"mfujito@fabrikam.com": "Mai Fujito",
		"cfo@contoso.com":      "Finance; Chief",
		"bare@contoso.com":     "",
	}, exchangeProtectedUsers([]any{
		"Mai Fujito;mfujito@fabrikam.com",
		"Finance; Chief;cfo@contoso.com",
		"bare@contoso.com",
		"No address;",
	}).Value)
	assert.Equal(t, map[string]any{}, exchangeProtectedUsers([]any{}).Value)
	assert.Nil(t, exchangeProtectedUsers(nil).Value)
}

// Synthetic: a default policy, a custom policy that a rule applies, and a
// custom policy without a rule, resolved in both directions.
func TestAntiPhishRulePolicyReferences(t *testing.T) {
	runtime := plugin.NewRuntime(nil, nil, false, CreateResource, NewResource, GetData, SetData, nil)
	exchange := &mqlMs365Exchangeonline{MqlRuntime: runtime}
	exchange.fetched = true

	policies, err := convertAntiPhishPolicies(exchange, []any{
		map[string]any{"Identity": "Office365 AntiPhish Default", "Name": "Office365 AntiPhish Default", "IsDefault": true, "Enabled": true},
		map[string]any{
			"Identity": "Executives", "Name": "Executives", "IsDefault": false, "Enabled": true,
			"TargetedUsersToProtect": []any{"Mai Fujito;mfujito@fabrikam.com"},
			"ExcludedDomains":        "partner.com",
		},
		map[string]any{"Identity": "Unused", "Name": "Unused", "Enabled": true},
	})
	require.NoError(t, err)
	require.Len(t, policies, 3)
	exchange.AntiPhishPolicies = plugin.TValue[[]any]{Data: policies, State: plugin.StateIsSet}

	rules, err := convertAntiPhishRules(exchange, []any{map[string]any{
		"Identity": "Executives rule", "Name": "Executives rule", "State": "Enabled", "Priority": float64(0),
		"AntiPhishPolicy": "executives", "SentToMemberOf": []any{"execs@contoso.com"},
	}})
	require.NoError(t, err)
	require.Len(t, rules, 1)
	exchange.AntiPhishRules = plugin.TValue[[]any]{Data: rules, State: plugin.StateIsSet}

	byDefault := policies[0].(*mqlMs365ExchangeonlineAntiPhishPolicyEntry)
	applied := policies[1].(*mqlMs365ExchangeonlineAntiPhishPolicyEntry)
	unused := policies[2].(*mqlMs365ExchangeonlineAntiPhishPolicyEntry)
	rule := rules[0].(*mqlMs365ExchangeonlineAntiPhishRule)

	policy, err := rule.antiPhishPolicy()
	require.NoError(t, err)
	assert.Same(t, applied, policy)
	assert.Equal(t, []any{"execs@contoso.com"}, rule.SentToMemberOf.Data)

	got, err := applied.rule()
	require.NoError(t, err)
	assert.Same(t, rule, got)
	assert.Equal(t, map[string]any{"mfujito@fabrikam.com": "Mai Fujito"}, applied.ProtectedUsers.Data)
	assert.Equal(t, []any{"partner.com"}, applied.ExcludedDomains.Data)

	// both read a null rule, and isDefault is what tells them apart
	for _, p := range []*mqlMs365ExchangeonlineAntiPhishPolicyEntry{byDefault, unused} {
		got, err = p.rule()
		require.NoError(t, err)
		assert.Nil(t, got)
		assert.True(t, p.Rule.IsNull())
	}
	assert.True(t, byDefault.IsDefault.Data)
	assert.True(t, unused.IsDefault.IsNull(), "a policy without the property does not claim to be custom")

	// rules that could not be read must not look like a policy nobody applies
	exchange.AntiPhishRules = plugin.TValue[[]any]{State: plugin.StateIsSet | plugin.StateIsNull}
	_, err = unused.rule()
	assert.ErrorContains(t, err, "could not be read")
}
