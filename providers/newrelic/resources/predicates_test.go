// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"encoding/json"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// New Relic answers a user with no upgrade request with an empty object rather
// than null, so the presence of the field cannot stand in for a real request.
//
// Synthetic: an empty pendingUpgradeRequest object; no live account showed
// this.
func TestUserEmptyPendingUpgradeObject(t *testing.T) {
	var user apiUser
	require.NoError(t, json.Unmarshal([]byte(`{"id":"1","pendingUpgradeRequest":{}}`), &user))
	assert.False(t, hasPendingUpgrade(user))
	assert.Equal(t, "", requestedUserType(user))
}

// Synthetic: every documented login method plus unknown ones; no live account
// showed this.
func TestIsSSOAuthentication(t *testing.T) {
	tests := map[string]bool{
		"SAML_SSO":   true,
		"OIDC_SSO":   true,
		"HEROKU_SSO": true,
		"PASSWORD":   false,
		"DISABLED":   false,
		"":           false,
		// A login method this provider has never seen must not be reported as
		// single sign-on. Failing the assertion prompts a look; passing it
		// would silently bless an unknown method.
		"SOMETHING_NEW": false,
		"saml_sso":      false,
	}
	for in, want := range tests {
		t.Run(in, func(t *testing.T) {
			assert.Equal(t, want, isSSOAuthentication(in))
		})
	}
}

// Synthetic: every documented login method; no live account showed this.
func TestIsPasswordAuthentication(t *testing.T) {
	assert.True(t, isPasswordAuthentication("PASSWORD"))
	assert.False(t, isPasswordAuthentication("SAML_SSO"))
	assert.False(t, isPasswordAuthentication("DISABLED"))
	assert.False(t, isPasswordAuthentication(""))
	assert.False(t, isPasswordAuthentication("password"))
}

// Synthetic: every documented provisioning method plus unknown ones; no live
// account showed this.
func TestIsScimProvisioning(t *testing.T) {
	assert.True(t, isScimProvisioning("SCIM"))
	assert.False(t, isScimProvisioning("MANUAL"))
	assert.False(t, isScimProvisioning("DISABLED"))
	assert.False(t, isScimProvisioning(""))
	assert.False(t, isScimProvisioning("scim"))
	assert.False(t, isScimProvisioning("SCIM_V2"), "an unrecognized method is not claimed to be automated")
}

// Synthetic: grants with an account, an organization, both and neither; no live
// account showed this.
func TestIsOrganizationWideGrant(t *testing.T) {
	assert.True(t, isOrganizationWideGrant(apiGrantedRole{OrganizationId: "org-1"}))
	assert.False(t, isOrganizationWideGrant(apiGrantedRole{AccountID: 1234567, OrganizationId: "org-1"}))
	assert.False(t, isOrganizationWideGrant(apiGrantedRole{AccountID: 1234567}))
	// Neither piece of evidence is present, so the broadest possible reading is
	// not asserted. Claiming it would raise a finding on every such grant.
	assert.False(t, isOrganizationWideGrant(apiGrantedRole{}))
}

// Synthetic: a rule with and without deletedAt; no live account showed this.
func TestIsRetentionRuleActive(t *testing.T) {
	var deleted nrTime
	require.NoError(t, deleted.UnmarshalJSON([]byte(`"2024-01-01T00:00:00Z"`)))

	assert.True(t, isRetentionRuleActive(apiRetentionRule{}))
	assert.False(t, isRetentionRuleActive(apiRetentionRule{DeletedAt: deleted}))
}
