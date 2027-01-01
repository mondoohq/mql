// Copyright Mondoo, Inc. 2024, 2027
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"encoding/json"
	"testing"

	imsclient "github.com/alibabacloud-go/ims-20190815/v4/client"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"go.mondoo.com/mql/providers-sdk/v1/plugin"
)

// decodeIdentityPreferences decodes an IMS GetSecurityPreference body the way
// the SDK does, by its JSON field names.
func decodeIdentityPreferences(t *testing.T, body string) ramIdentityPreferences {
	t.Helper()
	var resp imsclient.GetSecurityPreferenceResponseBody
	require.NoError(t, json.Unmarshal([]byte(body), &resp))
	return ramIdentityPreferencesFrom(resp.SecurityPreference)
}

func TestRamIdentityPreferencesFrom(t *testing.T) {
	// Synthetic: a hardened account, written from the field names of the ims
	// GetSecurityPreference reference; no target showed this. Each value
	// differs from its neighbours so that reading the wrong field is caught.
	got := decodeIdentityPreferences(t, `{"SecurityPreference":{
		"LoginProfilePreference":{"MFAOperationForLogin":"mandatory","AllowUserToLoginWithPasskey":true,
			"AllowUserToChangePassword":false,"EnableSaveMFATicket":false,"OperationForRiskLogin":"enforceVerify"},
		"AccessKeyPreference":{"AllowUserToManageAccessKeys":true,"AllowUserToManageServiceCredentials":false},
		"MFAPreference":{"AllowUserToManageMFADevices":true},
		"PersonalInfoPreference":{"AllowUserToManagePersonalDingTalk":false},
		"VerificationPreference":{"VerificationTypes":["sms","email"]},
		"MaxIdleDays":{"MaxIdleDaysForAccessKeys":90,"MaxIdleDaysForUsers":180}}}`)
	require.NotNil(t, got.mfaOperationForLogin)
	assert.Equal(t, "mandatory", *got.mfaOperationForLogin)
	assert.Equal(t, []any{"sms", "email"}, got.verificationTypes)
	require.NotNil(t, got.allowUserToLoginWithPasskey)
	assert.True(t, *got.allowUserToLoginWithPasskey)
	require.NotNil(t, got.allowUserToManageServiceCredentials)
	assert.False(t, *got.allowUserToManageServiceCredentials)
	require.NotNil(t, got.allowUserToManagePersonalDingTalk)
	assert.False(t, *got.allowUserToManagePersonalDingTalk)
	require.NotNil(t, got.maxIdleDaysForAccessKeys)
	assert.Equal(t, int64(90), *got.maxIdleDaysForAccessKeys)
	require.NotNil(t, got.maxIdleDaysForUsers)
	assert.Equal(t, int64(180), *got.maxIdleDaysForUsers)

	// Synthetic: the opposite boolean values and the other documented MFA
	// operations, so a field hardwired to one answer is caught.
	got = decodeIdentityPreferences(t, `{"SecurityPreference":{
		"LoginProfilePreference":{"MFAOperationForLogin":" adaptive ","AllowUserToLoginWithPasskey":false},
		"AccessKeyPreference":{"AllowUserToManageAccessKeys":false,"AllowUserToManageServiceCredentials":true},
		"PersonalInfoPreference":{"AllowUserToManagePersonalDingTalk":true}}}`)
	require.NotNil(t, got.mfaOperationForLogin)
	assert.Equal(t, "adaptive", *got.mfaOperationForLogin)
	assert.False(t, *got.allowUserToLoginWithPasskey)
	assert.True(t, *got.allowUserToManageServiceCredentials)
	assert.True(t, *got.allowUserToManagePersonalDingTalk)
}

func TestRamIdentityPreferencesFromAbsent(t *testing.T) {
	// Synthetic: preference groups present with no values in them. Nothing
	// was reported, so nothing may read as false, zero or an empty string.
	got := decodeIdentityPreferences(t, `{"SecurityPreference":{
		"LoginProfilePreference":{"MFAOperationForLogin":""},"AccessKeyPreference":{},
		"PersonalInfoPreference":{},"MaxIdleDays":{}}}`)
	assert.Nil(t, got.mfaOperationForLogin)
	assert.Nil(t, got.verificationTypes)
	assert.Nil(t, got.allowUserToLoginWithPasskey)
	assert.Nil(t, got.allowUserToManageServiceCredentials)
	assert.Nil(t, got.allowUserToManagePersonalDingTalk)
	assert.Nil(t, got.maxIdleDaysForAccessKeys)
	assert.Nil(t, got.maxIdleDaysForUsers)

	// Synthetic: no preference groups, and no response at all.
	assert.Equal(t, ramIdentityPreferences{}, decodeIdentityPreferences(t, `{"SecurityPreference":{}}`))
	assert.Equal(t, ramIdentityPreferences{}, ramIdentityPreferencesFrom(nil))

	// Synthetic: one idle limit reported without the other.
	got = decodeIdentityPreferences(t, `{"SecurityPreference":{"MaxIdleDays":{"MaxIdleDaysForUsers":365}}}`)
	assert.Nil(t, got.maxIdleDaysForAccessKeys)
	require.NotNil(t, got.maxIdleDaysForUsers)
	assert.Equal(t, int64(365), *got.maxIdleDaysForUsers)
}

func TestRamIdentityPreferencesVerificationTypes(t *testing.T) {
	// Synthetic: a reported but empty method list is an empty list, which is
	// a different answer from a list the account did not report.
	got := decodeIdentityPreferences(t, `{"SecurityPreference":{"VerificationPreference":{"VerificationTypes":[]}}}`)
	assert.NotNil(t, got.verificationTypes)
	assert.Empty(t, got.verificationTypes)

	// Synthetic: null and blank entries name no method and are dropped;
	// surrounding whitespace is trimmed.
	got = decodeIdentityPreferences(t, `{"SecurityPreference":{"VerificationPreference":{"VerificationTypes":[null," sms ","","email"]}}}`)
	assert.Equal(t, []any{"sms", "email"}, got.verificationTypes)
}

func TestRamOptionalValue(t *testing.T) {
	// Synthetic: a reported false stays a false and is not marked null.
	var field plugin.TValue[bool]
	v, err := ramOptionalValue(&field, new(false))
	require.NoError(t, err)
	assert.False(t, v)
	assert.Zero(t, field.State&plugin.StateIsNull)

	// Synthetic: an unreported value marks the field resolved and null.
	v, err = ramOptionalValue[bool](&field, nil)
	require.NoError(t, err)
	assert.False(t, v)
	assert.Equal(t, plugin.StateIsSet|plugin.StateIsNull, field.State)

	// Synthetic: a reported number is returned as is.
	var days plugin.TValue[int64]
	n, err := ramOptionalValue(&days, new(int64(730)))
	require.NoError(t, err)
	assert.Equal(t, int64(730), n)
	assert.Zero(t, days.State&plugin.StateIsNull)
}

func TestRamConditionClaims(t *testing.T) {
	// Synthetic: the example value from the ims CustomConditionClaims
	// reference; no target showed this.
	assert.Equal(t,
		map[string]any{"groups": "array", "department": "string"},
		ramConditionClaims(new(`[{"Name":"groups","Format":"array"},{"Name":"department","Format":"string"}]`)))

	// Synthetic: an entry without a name cannot be matched by a policy and is
	// skipped; surrounding whitespace on the name is dropped.
	assert.Equal(t,
		map[string]any{"team": "string"},
		ramConditionClaims(new(`[{"Name":"","Format":"array"},{"Name":" team ","Format":"string"}]`)))

	// Synthetic: absent, empty and undecodable values read as no claims.
	assert.Empty(t, ramConditionClaims(nil))
	assert.Empty(t, ramConditionClaims(new("")))
	assert.Empty(t, ramConditionClaims(new("  ")))
	assert.Empty(t, ramConditionClaims(new("groups,department")))
	assert.Empty(t, ramConditionClaims(new("[]")))
}
