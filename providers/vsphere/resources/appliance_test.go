// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"encoding/json"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	ssoadmintypes "github.com/vmware/govmomi/ssoadmin/types"
)

func TestSsoPasswordPolicyArgs(t *testing.T) {
	policy := &ssoadmintypes.AdminPasswordPolicy{
		Description:                      "default policy",
		ProhibitedPreviousPasswordsCount: 5,
		PasswordLifetimeDays:             90,
		PasswordFormat: ssoadmintypes.AdminPasswordFormat{
			LengthRestriction: ssoadmintypes.AdminPasswordFormatLengthRestriction{MinLength: 15, MaxLength: 64},
			AlphabeticRestriction: ssoadmintypes.AdminPasswordFormatAlphabeticRestriction{
				MinAlphabeticCount: 2,
				MinUppercaseCount:  1,
				MinLowercaseCount:  1,
			},
			MinNumericCount:                1,
			MinSpecialCharCount:            1,
			MaxIdenticalAdjacentCharacters: 3,
		},
	}

	args := ssoPasswordPolicyArgs(policy)
	want := map[string]any{
		"description":                      "default policy",
		"passwordLifetimeDays":             int64(90),
		"prohibitedPreviousPasswordsCount": int64(5),
		"minLength":                        int64(15),
		"maxLength":                        int64(64),
		"minAlphabeticCount":               int64(2),
		"minUppercaseCount":                int64(1),
		"minLowercaseCount":                int64(1),
		"minNumericCount":                  int64(1),
		"minSpecialCharCount":              int64(1),
		"maxIdenticalAdjacentCharacters":   int64(3),
	}
	for k, v := range want {
		require.Contains(t, args, k)
		assert.Equal(t, v, args[k].Value, k)
	}
}

func TestApplianceLocalAccountsPolicyResponse(t *testing.T) {
	var policy applianceLocalAccountsPolicyResponse
	require.NoError(t, json.Unmarshal([]byte(`{"max_days":90,"min_days":1,"warn_days":7}`), &policy))
	assert.Equal(t, applianceLocalAccountsPolicyResponse{MaxDays: 90, MinDays: 1, WarnDays: 7}, policy)

	// Every field is optional in the API.
	policy = applianceLocalAccountsPolicyResponse{}
	require.NoError(t, json.Unmarshal([]byte(`{}`), &policy))
	assert.Equal(t, applianceLocalAccountsPolicyResponse{}, policy)
}

func TestApplianceTimeSyncResponse(t *testing.T) {
	// GET /api/appliance/timesync returns a bare JSON string.
	var mode string
	require.NoError(t, json.Unmarshal([]byte(`"NTP"`), &mode))
	assert.Equal(t, "NTP", mode)
}
