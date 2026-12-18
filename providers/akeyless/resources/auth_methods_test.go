// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
)

func authMethodsByAccessID(t *testing.T, root *mqlAkeyless) map[string]*mqlAkeylessAuthMethod {
	t.Helper()
	list := root.GetAuthMethods()
	require.NoError(t, list.Error)
	out := map[string]*mqlAkeylessAuthMethod{}
	for _, a := range list.Data {
		am := a.(*mqlAkeylessAuthMethod)
		out[am.AccessId.Data] = am
	}
	return out
}

func TestAuthMethods(t *testing.T) {
	// Synthetic: fixtures in fakeAPI, from the AuthMethod model docs.
	root := newRoot(t, newTestRuntime(t, nil))
	ams := authMethodsByAccessID(t, root)
	require.Len(t, ams, 2)

	oidc := ams["p-oidc0001"]
	require.NotNil(t, oidc)
	assert.Equal(t, int64(1001), oidc.Id.Data)
	assert.Equal(t, "/ci/github-oidc", oidc.Name.Data)
	assert.Equal(t, "oidc", oidc.Type.Data)
	assert.Equal(t, []any{"10.0.0.0/8", "192.168.1.0/24"}, oidc.BoundIps.Data)
	assert.Equal(t, []any{}, oidc.GatewayBoundIps.Data)
	assert.Equal(t, int64(60), oidc.JwtTtlMinutes.Data)
	assert.True(t, oidc.ForceSubClaims.Data)
	assert.True(t, oidc.EnforceClientType.Data)
	assert.Equal(t, []any{"cli"}, oidc.AllowedClientTypes.Data)
	assert.True(t, oidc.DeleteProtection.Data)
	assert.Equal(t, time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC), *oidc.ExpiresAt.Data)
	assert.Equal(t, []any{int64(86400)}, oidc.ExpirationEventsSecondsBefore.Data)
	// Synthetic: a never-used method reports the zero date, which reads as null.
	assert.True(t, oidc.LastAccessedAt.State&plugin.StateIsNull != 0)

	rules := oidc.AccessRules.Data.(map[string]any)
	assert.Equal(t, "https://token.actions.githubusercontent.com", rules["issuer"])
	assert.Contains(t, rules, "bound_claims")
	assert.NotContains(t, rules, "client_secret", "secrets must never reach the access rules")

	assoc := oidc.GetRoleAssociations()
	require.NoError(t, assoc.Error)
	require.Len(t, assoc.Data, 1)
	ra := assoc.Data[0].(*mqlAkeylessRoleAssociation)
	assert.Equal(t, "ras-1", ra.Id.Data)
	assert.Equal(t, map[string]any{"repository": []any{"acme/app"}}, ra.SubClaims.Data)
	assert.True(t, ra.SubClaimsCaseSensitive.Data)
	role := ra.GetRole()
	require.NoError(t, role.Error)
	require.NotNil(t, role.Data)
	assert.Equal(t, "/deployers", role.Data.Name.Data)
	am := ra.GetAuthMethod()
	require.NoError(t, am.Error)
	assert.Equal(t, "p-oidc0001", am.Data.AccessId.Data)

	gws := oidc.GetGateways()
	require.NoError(t, gws.Error)
	require.Len(t, gws.Data, 1)
	assert.Equal(t, "acme-gw", gws.Data[0].(*mqlAkeylessGateway).Name.Data)

	apiKey := ams["p-apikey02"]
	require.NotNil(t, apiKey)
	assert.Equal(t, "api_key", apiKey.Type.Data)
	// Synthetic: access_expires 0 means the access never expires.
	assert.True(t, apiKey.ExpiresAt.State&plugin.StateIsNull != 0)
	assert.Equal(t, []any{}, apiKey.BoundIps.Data)
	assert.Equal(t, map[string]any{"alg": "RS256"}, apiKey.AccessRules.Data)
	// Synthetic: a method whose delete protection the answer omits reads null.
	assert.True(t, apiKey.DeleteProtection.State&plugin.StateIsNull != 0)
}

func TestAuthMethodRoles(t *testing.T) {
	// Synthetic: the auth method names one role twice, once without the
	// leading slash, and one role the account does not list.
	root := newRoot(t, newTestRuntime(t, map[string]string{
		"list-auth-methods": `{"auth_methods": [{"auth_method_name": "/m", "auth_method_access_id": "p-m",
		  "auth_method_roles_assoc": [
		    {"assoc_id": "ras-1", "role_name": "/deployers"},
		    {"assoc_id": "ras-2", "role_name": "deployers"},
		    {"assoc_id": "ras-3", "role_name": "/gone"}
		  ]}]}`,
	}))
	ams := authMethodsByAccessID(t, root)
	roles := ams["p-m"].GetRoles()
	require.NoError(t, roles.Error)
	require.Len(t, roles.Data, 1)
	assert.Equal(t, "/deployers", roles.Data[0].(*mqlAkeylessRole).Name.Data)
}
