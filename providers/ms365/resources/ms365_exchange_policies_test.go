// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"encoding/json"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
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
