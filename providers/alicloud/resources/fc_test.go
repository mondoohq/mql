// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

// TestRamRoleNameFromArn covers the RAM role ARN parser that maps a Function
// Compute execution/invocation role ARN to the role name used to resolve the
// typed ram.role reference. A parsing bug would break those cross-references.
func TestRamRoleNameFromArn(t *testing.T) {
	assert.Equal(t, "my-fc-role", ramRoleNameFromArn("acs:ram::1234567890:role/my-fc-role"))
	assert.Equal(t, "AliyunFCDefaultRole", ramRoleNameFromArn("acs:ram::1234567890:role/AliyunFCDefaultRole"))
	// service-linked role path form
	assert.Equal(t, "aliyunserviceroleforfc", ramRoleNameFromArn("acs:ram::1234567890:role/aliyunserviceroleforfc"))
	// no role segment
	assert.Equal(t, "", ramRoleNameFromArn("acs:ram::1234567890:user/bob"))
	assert.Equal(t, "", ramRoleNameFromArn(""))
}

// TestFcFunctionExposure covers how http triggers decide a function's
// publicNetworkAccess and internetReachable.
func TestFcFunctionExposure(t *testing.T) {
	const url = "https://svc-func-xxxxxxxx.cn-hangzhou.fcapp.run"
	cases := []struct {
		name          string
		triggers      []fcHttpTriggerExposure
		public, reach bool
	}{
		// Synthetic: trigger configs shaped as the HTTPTriggerConfig reference documents them.
		{"no triggers", nil, false, false},
		{"anonymous public url", []fcHttpTriggerExposure{{url, map[string]any{"authType": "anonymous"}}}, true, true},
		{"signed public url", []fcHttpTriggerExposure{{url, map[string]any{"authType": "function"}}}, true, false},
		{"jwt public url", []fcHttpTriggerExposure{{url, map[string]any{"authType": "jwt"}}}, true, false},
		{"authType absent defaults to function", []fcHttpTriggerExposure{{url, map[string]any{}}}, true, false},
		{"unparsed config", []fcHttpTriggerExposure{{url, nil}}, true, false},
		{"public url disabled", []fcHttpTriggerExposure{{url, map[string]any{"authType": "anonymous", "disableURLInternet": true}}}, false, false},
		{"disableURLInternet false", []fcHttpTriggerExposure{{url, map[string]any{"authType": "anonymous", "disableURLInternet": false}}}, true, true},
		{"no public url", []fcHttpTriggerExposure{{"", map[string]any{"authType": "anonymous"}}}, false, false},
		{"one of several triggers is open", []fcHttpTriggerExposure{
			{"", nil},
			{url, map[string]any{"authType": "function"}},
			{url, map[string]any{"authType": "Anonymous"}},
		}, true, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			public, reach := fcFunctionExposure(tc.triggers)
			assert.Equal(t, tc.public, public)
			assert.Equal(t, tc.reach, reach)
		})
	}
}
