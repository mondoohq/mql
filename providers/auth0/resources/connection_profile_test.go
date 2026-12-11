// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"encoding/json"
	"testing"

	"github.com/auth0/go-auth0/v3/management"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestConnectionProfileArgs(t *testing.T) {
	// Synthetic: a fully configured profile; no target showed this.
	var p management.ConnectionProfile
	require.NoError(t, json.Unmarshal([]byte(`{
		"id": "cop_1",
		"name": "partner-sso",
		"connection_name_prefix_template": "con-{org_id}-",
		"enabled_features": ["scim", "universal_logout"],
		"organization": {"show_as_button": "required", "assign_membership_on_login": "optional"},
		"domain_aliases_config": {"domain_verification": "required"},
		"provisioning": {
			"scim": {"tokens": {"scopes": ["get:users", "post:users"], "default_expiry": 86400, "max_allowed_expiry": 604800}},
			"google_workspace": {"sync_users": false}
		},
		"cross_app_access_resource_app": {"status": {"default_value": "disabled", "allowed_values": ["enabled", "disabled"]}},
		"strategy_overrides": {"okta": {"enabled_features": ["scim"]}}
	}`), &p))
	args, err := connectionProfileArgs(&p)
	require.NoError(t, err)
	assert.Equal(t, "cop_1", args["id"].Value)
	assert.Equal(t, "partner-sso", args["name"].Value)
	assert.Equal(t, "con-{org_id}-", args["connectionNamePrefixTemplate"].Value)
	assert.Equal(t, []any{"scim", "universal_logout"}, args["enabledFeatures"].Value)
	assert.Equal(t, "required", args["showAsButton"].Value)
	assert.Equal(t, "optional", args["assignMembershipOnLogin"].Value)
	assert.Equal(t, "required", args["domainVerification"].Value)
	assert.Equal(t, []any{"get:users", "post:users"}, args["scimTokenScopes"].Value)
	assert.Equal(t, int64(86400), args["scimTokenDefaultExpiry"].Value)
	assert.Equal(t, int64(604800), args["scimTokenMaxAllowedExpiry"].Value)
	assert.Equal(t, false, args["googleWorkspaceSyncUsers"].Value)
	assert.Equal(t, "disabled", args["crossAppAccessDefaultStatus"].Value)
	assert.Equal(t, []any{"enabled", "disabled"}, args["crossAppAccessAllowedStatuses"].Value)
	overrides := args["strategyOverrides"].Value.(map[string]any)
	assert.Equal(t, map[string]any{"enabled_features": []any{"scim"}}, overrides["okta"])

	// Synthetic: a profile with only an id and name; settings are null, lists empty.
	var bare management.ConnectionProfile
	require.NoError(t, json.Unmarshal([]byte(`{"id": "cop_2", "name": "minimal"}`), &bare))
	args, err = connectionProfileArgs(&bare)
	require.NoError(t, err)
	assert.Nil(t, args["showAsButton"].Value)
	assert.Nil(t, args["domainVerification"].Value)
	assert.Nil(t, args["scimTokenDefaultExpiry"].Value)
	assert.Nil(t, args["googleWorkspaceSyncUsers"].Value)
	assert.Nil(t, args["crossAppAccessDefaultStatus"].Value)
	assert.Nil(t, args["strategyOverrides"].Value)
	assert.Equal(t, []any{}, args["enabledFeatures"].Value)
	assert.Equal(t, []any{}, args["scimTokenScopes"].Value)

	// Synthetic: SCIM tokens with no expiry set; both expiries null.
	var noExpiry management.ConnectionProfile
	require.NoError(t, json.Unmarshal([]byte(`{"id": "cop_3", "provisioning": {"scim": {"tokens": {"scopes": ["get:users"]}}}}`), &noExpiry))
	args, err = connectionProfileArgs(&noExpiry)
	require.NoError(t, err)
	assert.Nil(t, args["scimTokenDefaultExpiry"].Value)
	assert.Nil(t, args["scimTokenMaxAllowedExpiry"].Value)
}
