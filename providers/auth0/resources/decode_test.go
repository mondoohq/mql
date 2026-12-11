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

func TestClientAnonymousSessionsDecode(t *testing.T) {
	// Synthetic: anonymous sessions on, off, and not reported; no target showed this.
	var on management.Client
	require.NoError(t, json.Unmarshal([]byte(`{"client_id":"a","anonymous_sessions":{"active":true}}`), &on))
	got := anonymousSessionsActive(on.AnonymousSessions)
	require.NotNil(t, got)
	assert.True(t, *got)

	var off management.Client
	require.NoError(t, json.Unmarshal([]byte(`{"client_id":"a","anonymous_sessions":{"active":false}}`), &off))
	got = anonymousSessionsActive(off.AnonymousSessions)
	require.NotNil(t, got)
	assert.False(t, *got)

	var absent management.Client
	require.NoError(t, json.Unmarshal([]byte(`{"client_id":"a"}`), &absent))
	assert.Nil(t, anonymousSessionsActive(absent.AnonymousSessions))
}

func TestMyOrganizationArgs(t *testing.T) {
	// Synthetic: every My Organization setting present; no target showed this.
	var c management.Client
	require.NoError(t, json.Unmarshal([]byte(`{
		"client_id": "a",
		"my_organization_configuration": {
			"allowed_strategies": ["okta", "samlp"],
			"connection_deletion_behavior": "allow_if_empty",
			"invitation_landing_client_id": "landing",
			"enforce_permission_ceiling": true,
			"enforce_self_assignment_restriction": false
		}
	}`), &c))
	require.NotNil(t, c.MyOrganizationConfiguration)

	args := myOrganizationArgs(c.MyOrganizationConfiguration)
	assert.Equal(t, true, args["enforcePermissionCeiling"].Value)
	assert.Equal(t, false, args["enforceSelfAssignmentRestriction"].Value)
	assert.Equal(t, []any{"okta", "samlp"}, args["allowedStrategies"].Value)
	assert.Equal(t, "allow_if_empty", args["connectionDeletionBehavior"].Value)
	// The invitationLandingClient accessor resolves this cached ID.
	require.NotNil(t, c.MyOrganizationConfiguration.InvitationLandingClientID)
	assert.Equal(t, "landing", *c.MyOrganizationConfiguration.InvitationLandingClientID)

	// Synthetic: settings the API omits stay null rather than reading as false or empty.
	empty := myOrganizationArgs(&management.ClientMyOrganizationResponseConfiguration{})
	assert.Nil(t, empty["enforcePermissionCeiling"].Value)
	assert.Nil(t, empty["enforceSelfAssignmentRestriction"].Value)
	assert.Nil(t, empty["allowedStrategies"].Value)
	assert.Nil(t, empty["connectionDeletionBehavior"].Value)
}

func TestNewMyOrganizationNilConfig(t *testing.T) {
	id := "a"
	d, err := newMqlAuth0ClientMyOrganization(nil, &id, nil)
	require.NoError(t, err)
	assert.Nil(t, d.Value)
}

func TestClientJwtConfiguration(t *testing.T) {
	// Synthetic: the dict keeps the alg and lifetimeInSeconds keys it carried before the SDK renamed the struct.
	var c management.Client
	require.NoError(t, json.Unmarshal([]byte(`{
		"client_id": "a",
		"jwt_configuration": {"alg": "HS256", "lifetime_in_seconds": 36000, "secret_encoded": false}
	}`), &c))
	assert.Equal(t, map[string]any{"alg": "HS256", "lifetimeInSeconds": 36000}, jwtConfiguration(c.JwtConfiguration))

	// Synthetic: no JWT configuration is an empty dict.
	assert.Equal(t, map[string]any{}, jwtConfiguration(nil))
}

func TestClientAuthenticationMethods(t *testing.T) {
	// Synthetic: private key JWT and CA-based mTLS configured; no target showed this.
	var c management.Client
	require.NoError(t, json.Unmarshal([]byte(`{
		"client_id": "a",
		"client_authentication_methods": {
			"private_key_jwt": {"credentials": [{"id": "cred_1"}]},
			"tls_client_auth": {"credentials": [{"id": "cred_2"}]}
		}
	}`), &c))
	assert.Equal(t, []any{"private_key_jwt", "tls_client_auth"}, authenticationMethods(c.ClientAuthenticationMethods))
	assert.Equal(t, []any{}, authenticationMethods(nil))

	// Synthetic: workload identity federation configured; no target showed this.
	var wf management.Client
	require.NoError(t, json.Unmarshal([]byte(`{
		"client_id": "b",
		"client_authentication_methods": {
			"workload_federation": {"issuer_id": "wii_1", "rules": [{"claim": "sub", "pattern": "repo:*"}]}
		}
	}`), &wf))
	assert.Equal(t, []any{"workload_federation"}, authenticationMethods(wf.ClientAuthenticationMethods))
}

func TestRefreshTokenSettings(t *testing.T) {
	// Synthetic: rotating, expiring refresh tokens; no target showed this.
	var c management.Client
	require.NoError(t, json.Unmarshal([]byte(`{
		"client_id": "a",
		"refresh_token": {
			"rotation_type": "rotating",
			"expiration_type": "expiring",
			"leeway": 5,
			"token_lifetime": 2592000,
			"idle_token_lifetime": 1296000
		}
	}`), &c))
	rt := refreshTokenSettings(c.RefreshToken)
	require.NotNil(t, rt.rotationType)
	require.NotNil(t, rt.expirationType)
	require.NotNil(t, rt.leeway)
	require.NotNil(t, rt.tokenLifetime)
	require.NotNil(t, rt.idleTokenLifetime)
	assert.Equal(t, "rotating", *rt.rotationType)
	assert.Equal(t, "expiring", *rt.expirationType)
	assert.Equal(t, 5, *rt.leeway)
	assert.Equal(t, 2592000, *rt.tokenLifetime)
	assert.Equal(t, 1296000, *rt.idleTokenLifetime)

	// Synthetic: the SDK decodes an absent rotation type as "", which must read as null.
	var partial management.Client
	require.NoError(t, json.Unmarshal([]byte(`{"client_id": "a", "refresh_token": {"leeway": 0}}`), &partial))
	rt = refreshTokenSettings(partial.RefreshToken)
	assert.Nil(t, rt.rotationType)
	assert.Nil(t, rt.expirationType)
	require.NotNil(t, rt.leeway)
	assert.Equal(t, 0, *rt.leeway)

	assert.Equal(t, clientRefreshToken{}, refreshTokenSettings(nil))
}

func TestSubjectTypePolicies(t *testing.T) {
	// Synthetic: all three policies set; no target showed this.
	var rs management.ResourceServer
	require.NoError(t, json.Unmarshal([]byte(`{
		"subject_type_authorization": {
			"user": {"policy": "allow_all"},
			"client": {"policy": "require_client_grant"},
			"anonymous_user": {"policy": "deny_all"}
		}
	}`), &rs))
	user, client, anon := subjectTypePolicies(rs.SubjectTypeAuthorization)
	require.NotNil(t, user)
	require.NotNil(t, client)
	require.NotNil(t, anon)
	assert.Equal(t, "allow_all", *user)
	assert.Equal(t, "require_client_grant", *client)
	assert.Equal(t, "deny_all", *anon)

	// Synthetic: only the client policy set.
	var partial management.ResourceServer
	require.NoError(t, json.Unmarshal([]byte(`{"subject_type_authorization": {"client": {"policy": "deny_all"}}}`), &partial))
	user, client, anon = subjectTypePolicies(partial.SubjectTypeAuthorization)
	assert.Nil(t, user)
	require.NotNil(t, client)
	assert.Equal(t, "deny_all", *client)
	assert.Nil(t, anon)

	user, client, anon = subjectTypePolicies(nil)
	assert.Nil(t, user)
	assert.Nil(t, client)
	assert.Nil(t, anon)
}

func TestProofOfPossession(t *testing.T) {
	// Synthetic: DPoP required for public clients; no target showed this.
	var rs management.ResourceServer
	require.NoError(t, json.Unmarshal([]byte(`{
		"proof_of_possession": {"mechanism": "dpop", "required": true, "required_for": "public_clients"}
	}`), &rs))
	mech, req, reqFor := proofOfPossession(rs.ProofOfPossession)
	require.NotNil(t, mech)
	require.NotNil(t, req)
	require.NotNil(t, reqFor)
	assert.Equal(t, "dpop", *mech)
	assert.True(t, *req)
	assert.Equal(t, "public_clients", *reqFor)

	// Synthetic: not configured, every value null rather than false.
	mech, req, reqFor = proofOfPossession(nil)
	assert.Nil(t, mech)
	assert.Nil(t, req)
	assert.Nil(t, reqFor)
}

func TestAccessTokenCustomClaims(t *testing.T) {
	// Synthetic: claims with and without names; no target showed this.
	var rs management.ResourceServer
	require.NoError(t, json.Unmarshal([]byte(`{
		"access_token": {"claims_mapping": {"custom_claims": [
			{"name": "tenant", "expression": "user.app_metadata.tenant"},
			{"name": "", "expression": "ignored"},
			{"expression": "no name"},
			{"name": "flag"}
		]}}
	}`), &rs))
	got := accessTokenCustomClaims(rs.AccessToken)
	assert.Equal(t, map[string]any{
		"tenant": "user.app_metadata.tenant",
		"flag":   "",
	}, got.Value)

	assert.Nil(t, accessTokenCustomClaims(nil).Value)
	assert.Nil(t, accessTokenCustomClaims(&management.ResourceServerAccessToken{}).Value)
	assert.Nil(t, accessTokenCustomClaims(&management.ResourceServerAccessToken{
		ClaimsMapping: &management.ResourceServerAccessTokenClaimsMapping{},
	}).Value)
}

func TestTenantSessionSettings(t *testing.T) {
	// Synthetic: anonymous sessions configured; no target showed this.
	var tn management.GetTenantSettingsResponseContent
	require.NoError(t, json.Unmarshal([]byte(`{"sessions": {
		"oidc_logout_prompt_enabled": false,
		"anonymous": {"lifetime_in_minutes": 30, "activate_cookie": true}
	}}`), &tn))
	prompt, lifetime, cookie := tenantSessionSettings(tn.Sessions)
	require.NotNil(t, prompt)
	require.NotNil(t, lifetime)
	require.NotNil(t, cookie)
	assert.False(t, *prompt)
	assert.Equal(t, 30, *lifetime)
	assert.True(t, *cookie)

	// Synthetic: anonymous sessions not enabled.
	var noAnon management.GetTenantSettingsResponseContent
	require.NoError(t, json.Unmarshal([]byte(`{"sessions": {"oidc_logout_prompt_enabled": true}}`), &noAnon))
	prompt, lifetime, cookie = tenantSessionSettings(noAnon.Sessions)
	require.NotNil(t, prompt)
	assert.True(t, *prompt)
	assert.Nil(t, lifetime)
	assert.Nil(t, cookie)

	prompt, lifetime, cookie = tenantSessionSettings(nil)
	assert.Nil(t, prompt)
	assert.Nil(t, lifetime)
	assert.Nil(t, cookie)
}

func TestTenantFlagsKeepUnmodeledKeys(t *testing.T) {
	// Synthetic: one flag the SDK models and one it does not; the flags dict must carry both.
	var tn management.GetTenantSettingsResponseContent
	require.NoError(t, json.Unmarshal([]byte(`{"flags": {
		"enable_apis_section": true,
		"some_future_flag": false
	}}`), &tn))
	flags, err := jsonDict(tn.Flags)
	require.NoError(t, err)
	assert.Equal(t, map[string]any{"enable_apis_section": true, "some_future_flag": false}, flags)
}

func TestOrganizationMetadata(t *testing.T) {
	// Synthetic: a null metadata value is left out rather than reported as "".
	var o management.Organization
	require.NoError(t, json.Unmarshal([]byte(`{"id": "org_1", "metadata": {"tier": "gold", "unset": null}}`), &o))
	assert.Equal(t, map[string]any{"tier": "gold"}, organizationMetadata(o.Metadata))
	assert.Equal(t, map[string]any{}, organizationMetadata(nil))
}

func TestRolePermission(t *testing.T) {
	// Synthetic: the dict keeps the camelCase keys the permissions field has always carried.
	var p management.PermissionsResponsePayload
	require.NoError(t, json.Unmarshal([]byte(`{
		"permission_name": "read:users",
		"resource_server_identifier": "https://api.example.com",
		"resource_server_name": "Example"
	}`), &p))
	assert.Equal(t, map[string]any{
		"permissionName":           "read:users",
		"resourceServerIdentifier": "https://api.example.com",
		"resourceServerName":       "Example",
		"description":              "",
	}, rolePermission(&p))
}

func TestUserIdentities(t *testing.T) {
	// Synthetic: a social identity with a numeric user_id and a database identity with a string one.
	var u management.UserResponseSchema
	require.NoError(t, json.Unmarshal([]byte(`{
		"user_id": "github|123",
		"identities": [
			{"connection": "github", "provider": "github", "user_id": 123, "isSocial": true},
			{"connection": "Username-Password-Authentication", "provider": "auth0", "user_id": "abc", "isSocial": false}
		]
	}`), &u))
	got, err := userIdentities(u.Identities)
	require.NoError(t, err)
	require.Len(t, got, 2)
	assert.Equal(t, map[string]any{
		"connection": "github", "provider": "github", "user_id": "123", "isSocial": true,
	}, got[0])
	assert.Equal(t, "abc", got[1].(map[string]any)["user_id"])

	got, err = userIdentities(nil)
	require.NoError(t, err)
	assert.Equal(t, []any{}, got)
}
