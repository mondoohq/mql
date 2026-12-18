// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

// Synthetic: from https://duo.com/docs/adminapi#policy-section-data. A
// custom policy that does not set a section inherits it, which reads as
// "not set" rather than an empty value.
func TestPolicySections(t *testing.T) {
	sections := map[string]any{
		"new_user":               map[string]any{"new_user_behavior": "deny"},
		"authentication_methods": map[string]any{"allowed_auth_list": "duo-push, webauthn-roaming", "blocked_auth_list": []any{"sms", "phonecall", 3}},
		"broken":                 "not an object",
	}

	v, ok := sectionString(sections, "new_user", "new_user_behavior")
	assert.True(t, ok)
	assert.Equal(t, "deny", v)
	_, ok = sectionString(sections, "authentication_policy", "user_auth_behavior")
	assert.False(t, ok)
	_, ok = sectionString(sections, "broken", "x")
	assert.False(t, ok)
	_, ok = sectionString(nil, "new_user", "new_user_behavior")
	assert.False(t, ok)

	list, ok := sectionList(sections, "authentication_methods", "allowed_auth_list")
	assert.True(t, ok)
	assert.Equal(t, []string{"duo-push", "webauthn-roaming"}, list)
	list, ok = sectionList(sections, "authentication_methods", "blocked_auth_list")
	assert.True(t, ok)
	assert.Equal(t, []string{"sms", "phonecall"}, list)
	_, ok = sectionList(sections, "user_location", "deny_access_countries_list")
	assert.False(t, ok)

	args := policyArgs(apiPolicy{PolicyKey: "POXXXXXXXXXXXXXXXXXX", PolicyName: "p", Sections: sections})
	assert.Equal(t, "deny", args["newUserBehavior"].Value)
	assert.Nil(t, args["userAuthBehavior"].Value)
	assert.Equal(t, false, args["isGlobalPolicy"].Value)
	assert.Nil(t, args["createdAt"].Value)
}

// Synthetic: the global policy covers integrations without a custom policy,
// a custom policy those that name it; no target showed this.
func TestPolicyAppliesTo(t *testing.T) {
	assert.True(t, policyAppliesTo(true, "global", ""))
	assert.False(t, policyAppliesTo(true, "global", "PO1"))
	assert.True(t, policyAppliesTo(false, "PO1", "PO1"))
	assert.False(t, policyAppliesTo(false, "PO1", "PO2"))
	assert.False(t, policyAppliesTo(false, "PO1", ""))
}
