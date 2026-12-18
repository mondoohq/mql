// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"encoding/json"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Synthetic: from https://duo.com/docs/adminapi#integrations and
// #policies. The secret key is never read into the resource.
func TestIntegrationsAndPolicies(t *testing.T) {
	runtime, _ := newTestRuntime(t, nil)
	root := testRoot(t, runtime)

	integrations := root.GetIntegrations()
	require.NoError(t, integrations.Error)
	require.Len(t, integrations.Data, 2)

	intranet := byField(t, integrations.Data, func(in *mqlDuoIntegration) string { return in.IntegrationKey.Data }, "DIWEBSDKXXXXXXXXXXXX")
	assert.Equal(t, "PERMITTED_GROUPS", intranet.UserAccess.Data)
	assert.False(t, intranet.SelfServiceAllowed.Data)
	assert.True(t, intranet.UniversalPromptEnabled.Data)
	assert.Equal(t, "High", intranet.SensitivityLevel.Data)
	assert.Equal(t, []any{}, intranet.NetworksForApiAccess.Data)
	noPolicy := intranet.GetPolicy()
	require.NoError(t, noPolicy.Error)
	assert.True(t, noPolicy.IsNull())
	allowed := intranet.GetGroupsAllowed()
	require.NoError(t, allowed.Error)
	require.Len(t, allowed.Data, 1)
	owners := intranet.GetBusinessOwners()
	require.NoError(t, owners.Error)
	require.Len(t, owners.Data, 1)
	assert.Equal(t, "jsmith", owners.Data[0].(*mqlDuoUser).Username.Data)

	adminAPI := byField(t, integrations.Data, func(in *mqlDuoIntegration) string { return in.IntegrationKey.Data }, "DIADMINXXXXXXXXXXXXX")
	// Settings the record sets to 1, in a fixed order; integrations and
	// write_resource are 0 and left out.
	assert.Equal(t, []any{"admins", "info", "read_log", "read_resource", "settings"}, adminAPI.AdminApiPermissions.Data)
	// Not an Admin API integration, though the record carries the settings
	// as 0: null, not an empty list.
	assert.True(t, intranet.AdminApiPermissions.IsNull())
	assert.Equal(t, []any{"192.0.2.0/24", "198.51.100.7"}, adminAPI.NetworksForApiAccess.Data)
	assert.True(t, adminAPI.SensitivityLevel.IsNull())
	// Absent from the record: null, not false.
	assert.True(t, adminAPI.UniversalPromptEnabled.IsNull())

	policy := adminAPI.GetPolicy()
	require.NoError(t, policy.Error)
	require.NotNil(t, policy.Data)
	assert.Equal(t, "bypass", policy.Data.UserAuthBehavior.Data)
	assert.Equal(t, "no-mfa", policy.Data.NewUserBehavior.Data)
	// The bypass policy does not set authentication_methods: inherited.
	assert.True(t, policy.Data.AllowedAuthMethods.IsNull())
	applied := policy.Data.GetIntegrations()
	require.NoError(t, applied.Error)
	require.Len(t, applied.Data, 1)
	assert.Same(t, adminAPI, applied.Data[0])

	global := root.GetGlobalPolicy()
	require.NoError(t, global.Error)
	assert.True(t, global.Data.IsGlobalPolicy.Data)
	assert.Equal(t, "enroll", global.Data.NewUserBehavior.Data)
	assert.Equal(t, []any{"desktop", "duo-passcode", "phonecall"}, global.Data.BlockedAuthMethods.Data)
	globalApplied := global.Data.GetIntegrations()
	require.NoError(t, globalApplied.Error)
	require.Len(t, globalApplied.Data, 1, "the global policy covers the integration without a custom policy")
	assert.Equal(t, "Intranet", globalApplied.Data[0].(*mqlDuoIntegration).Name.Data)
	policies := root.GetPolicies()
	require.NoError(t, policies.Error)
	assert.Contains(t, policies.Data, any(global.Data))

	// No secret key anywhere in what the provider holds of an integration.
	for _, in := range integrations.Data {
		v := in.(*mqlDuoIntegration)
		for _, field := range []string{v.Name.Data, v.Notes.Data, v.Greeting.Data, v.IntegrationKey.Data, v.Type.Data} {
			assert.NotContains(t, field, "1234")
			assert.NotContains(t, field, "5678")
		}
	}
}

// Synthetic: an Admin API integration that reports no adminapi_* setting at
// all reads null; one that grants none reads an empty list.
func TestAdminAPIPermissions(t *testing.T) {
	_, ok := adminAPIPermissions(apiIntegration{Type: "adminapi"})
	assert.False(t, ok)

	var in apiIntegration
	require.NoError(t, json.Unmarshal([]byte(`{"type":"adminapi","adminapi_read_log":0,"adminapi_admins_read":"1"}`), &in))
	perms, ok := adminAPIPermissions(in)
	assert.True(t, ok)
	assert.Equal(t, []string{"admins_read"}, perms)

	in = apiIntegration{}
	require.NoError(t, json.Unmarshal([]byte(`{"type":"adminapi","adminapi_read_log":0}`), &in))
	perms, ok = adminAPIPermissions(in)
	assert.True(t, ok)
	assert.Equal(t, []string{}, perms)
}
