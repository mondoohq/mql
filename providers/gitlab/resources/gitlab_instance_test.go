// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strconv"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	gitlab "gitlab.com/gitlab-org/api/client-go/v3"
	"go.mondoo.com/mql/llx"
)

// The group-hook repositoryUpdateEvents field shipped as a permanent false
// because the GitLab API never sent the attribute and the SDK typed it as a
// plain bool. Every posture field added here is decoded through a pointer for
// exactly that reason, and these tests pin the JSON tags and the absent case so
// the same bug cannot come back through a typo.

func newTestClient(t *testing.T, handler http.Handler) (*gitlab.Client, *httptest.Server) {
	t.Helper()
	server := httptest.NewServer(handler)
	t.Cleanup(server.Close)

	client, err := gitlab.NewClient("test-token", gitlab.WithBaseURL(server.URL))
	require.NoError(t, err)
	return client, server
}

//
// Instance settings decoding
//

func TestInstanceSettingsPolicyDecodesEveryTag(t *testing.T) {
	// Values are deliberately distinct so a tag copied onto the wrong field
	// fails rather than coincidentally matching its neighbour.
	payload := []byte(`{
		"password_number_required": true,
		"password_symbol_required": true,
		"password_uppercase_required": true,
		"password_lowercase_required": true,
		"enforce_pat_expiration": true,
		"enforce_ssh_key_expiration": true,
		"git_two_factor_session_expiry": 120,
		"require_personal_access_token_expiry": true,
		"max_personal_access_token_lifetime": 30,
		"service_access_tokens_expiration_enforced": true,
		"allow_runner_registration_token": true,
		"runner_token_expiration_interval": 604800,
		"group_runner_token_expiration_interval": 1209600,
		"project_runner_token_expiration_interval": 2592000,
		"rsa_key_restriction": 2048,
		"dsa_key_restriction": -1,
		"ecdsa_key_restriction": 256,
		"ecdsa_sk_key_restriction": 384,
		"ed25519_key_restriction": 0,
		"ed25519_sk_key_restriction": -1,
		"max_login_attempts": 5,
		"failed_login_attempts_unlock_period_in_minutes": 15,
		"unique_ips_limit_enabled": true,
		"unique_ips_limit_per_user": 3,
		"unique_ips_limit_time_window": 3600,
		"disable_password_authentication_for_users_with_sso_identities": true,
		"login_recaptcha_protection_enabled": true,
		"admin_mode": true,
		"session_expire_from_init": true,
		"deactivate_dormant_users": true,
		"deactivate_dormant_users_period": 90,
		"enforce_ci_inbound_job_token_scope_enabled": true,
		"package_registry_allow_anyone_to_pull_option": true
	}`)

	policy := &instanceSettingsPolicy{}
	require.NoError(t, json.Unmarshal(payload, policy))

	require.NotNil(t, policy.PasswordNumberRequired)
	assert.True(t, *policy.PasswordNumberRequired)
	require.NotNil(t, policy.PasswordSymbolRequired)
	assert.True(t, *policy.PasswordSymbolRequired)
	require.NotNil(t, policy.PasswordUppercaseRequired)
	assert.True(t, *policy.PasswordUppercaseRequired)
	require.NotNil(t, policy.PasswordLowercaseRequired)
	assert.True(t, *policy.PasswordLowercaseRequired)
	require.NotNil(t, policy.EnforcePATExpiration)
	assert.True(t, *policy.EnforcePATExpiration)
	require.NotNil(t, policy.EnforceSSHKeyExpiration)
	assert.True(t, *policy.EnforceSSHKeyExpiration)
	require.NotNil(t, policy.GitTwoFactorSessionExpiry)
	assert.EqualValues(t, 120, *policy.GitTwoFactorSessionExpiry)
	require.NotNil(t, policy.RequirePersonalAccessTokenExpiry)
	assert.True(t, *policy.RequirePersonalAccessTokenExpiry)
	require.NotNil(t, policy.MaxPersonalAccessTokenLifetime)
	assert.EqualValues(t, 30, *policy.MaxPersonalAccessTokenLifetime)
	require.NotNil(t, policy.ServiceAccessTokensExpirationEnforced)
	assert.True(t, *policy.ServiceAccessTokensExpirationEnforced)
	require.NotNil(t, policy.AllowRunnerRegistrationToken)
	assert.True(t, *policy.AllowRunnerRegistrationToken)
	require.NotNil(t, policy.RunnerTokenExpirationInterval)
	assert.EqualValues(t, 604800, *policy.RunnerTokenExpirationInterval)
	require.NotNil(t, policy.GroupRunnerTokenExpirationInterval)
	assert.EqualValues(t, 1209600, *policy.GroupRunnerTokenExpirationInterval)
	require.NotNil(t, policy.ProjectRunnerTokenExpirationInterval)
	assert.EqualValues(t, 2592000, *policy.ProjectRunnerTokenExpirationInterval)

	require.NotNil(t, policy.RSAKeyRestriction)
	assert.EqualValues(t, 2048, *policy.RSAKeyRestriction)
	require.NotNil(t, policy.DSAKeyRestriction)
	assert.EqualValues(t, -1, *policy.DSAKeyRestriction)
	require.NotNil(t, policy.ECDSAKeyRestriction)
	assert.EqualValues(t, 256, *policy.ECDSAKeyRestriction)
	require.NotNil(t, policy.ECDSASKKeyRestriction)
	assert.EqualValues(t, 384, *policy.ECDSASKKeyRestriction)
	require.NotNil(t, policy.Ed25519KeyRestriction)
	assert.EqualValues(t, 0, *policy.Ed25519KeyRestriction)
	require.NotNil(t, policy.Ed25519SKKeyRestriction)
	assert.EqualValues(t, -1, *policy.Ed25519SKKeyRestriction)

	require.NotNil(t, policy.MaxLoginAttempts)
	assert.EqualValues(t, 5, *policy.MaxLoginAttempts)
	require.NotNil(t, policy.FailedLoginAttemptsUnlockPeriodInMinutes)
	assert.EqualValues(t, 15, *policy.FailedLoginAttemptsUnlockPeriodInMinutes)
	require.NotNil(t, policy.UniqueIPsLimitEnabled)
	assert.True(t, *policy.UniqueIPsLimitEnabled)
	require.NotNil(t, policy.UniqueIPsLimitPerUser)
	assert.EqualValues(t, 3, *policy.UniqueIPsLimitPerUser)
	require.NotNil(t, policy.UniqueIPsLimitTimeWindow)
	assert.EqualValues(t, 3600, *policy.UniqueIPsLimitTimeWindow)
	require.NotNil(t, policy.DisablePasswordAuthenticationForUsersWithSSOIdentities)
	assert.True(t, *policy.DisablePasswordAuthenticationForUsersWithSSOIdentities)
	require.NotNil(t, policy.LoginRecaptchaProtectionEnabled)
	assert.True(t, *policy.LoginRecaptchaProtectionEnabled)
	require.NotNil(t, policy.AdminMode)
	assert.True(t, *policy.AdminMode)
	require.NotNil(t, policy.SessionExpireFromInit)
	assert.True(t, *policy.SessionExpireFromInit)
	require.NotNil(t, policy.DeactivateDormantUsers)
	assert.True(t, *policy.DeactivateDormantUsers)
	require.NotNil(t, policy.DeactivateDormantUsersPeriod)
	assert.EqualValues(t, 90, *policy.DeactivateDormantUsersPeriod)

	require.NotNil(t, policy.EnforceCIInboundJobTokenScopeEnabled)
	assert.True(t, *policy.EnforceCIInboundJobTokenScopeEnabled)
	require.NotNil(t, policy.PackageRegistryAllowAnyoneToPullOption)
	assert.True(t, *policy.PackageRegistryAllowAnyoneToPullOption)
}

func TestInstanceSettingsPolicyKeepsUnreportedSettingsNull(t *testing.T) {
	t.Run("attribute absent from the response", func(t *testing.T) {
		// What an older self-managed release sends: the settings object is
		// there, the newer attributes are simply not in it.
		policy := &instanceSettingsPolicy{}
		require.NoError(t, json.Unmarshal([]byte(`{"id":1,"signup_enabled":true}`), policy))

		assert.Nil(t, policy.RequirePersonalAccessTokenExpiry,
			"an unreported setting must stay null, not report as not-enforced")
		assert.Nil(t, policy.AllowRunnerRegistrationToken)
		assert.Nil(t, policy.EnforceCIInboundJobTokenScopeEnabled)
		assert.Nil(t, policy.PackageRegistryAllowAnyoneToPullOption)
		assert.Nil(t, policy.AdminMode)
		assert.Nil(t, policy.DisablePasswordAuthenticationForUsersWithSSOIdentities)
		assert.Nil(t, policy.RSAKeyRestriction)
		assert.Nil(t, policy.MaxLoginAttempts)
		assert.Nil(t, policy.MaxPersonalAccessTokenLifetime)
	})

	t.Run("paid settings on Community Edition", func(t *testing.T) {
		// Measured: GitLab CE 19.7.0, 2026-12-23. The response has 574 settings,
		// these are not among them, and passwordAuthenticationEnabledForGit is.
		args := map[string]*llx.RawData{}
		policy := &instanceSettingsPolicy{}
		require.NoError(t, json.Unmarshal([]byte(`{"password_authentication_enabled_for_git": true}`), policy))
		setInstanceSettingsPolicyArgs(args, policy)
		for _, field := range []string{"passwordNumberRequired", "passwordSymbolRequired", "passwordUppercaseRequired", "passwordLowercaseRequired", "enforcePatExpiration", "enforceSshKeyExpiration", "gitTwoFactorSessionExpiry"} {
			require.Contains(t, args, field)
			assert.Nil(t, args[field].Value, field)
		}
	})

	t.Run("attribute explicitly null", func(t *testing.T) {
		// GitLab sends null for "no ceiling configured" on the lifetime and
		// lockout settings. That has to stay null too, not collapse to 0.
		policy := &instanceSettingsPolicy{}
		require.NoError(t, json.Unmarshal([]byte(`{
			"max_personal_access_token_lifetime": null,
			"max_login_attempts": null,
			"runner_token_expiration_interval": null
		}`), policy))

		assert.Nil(t, policy.MaxPersonalAccessTokenLifetime)
		assert.Nil(t, policy.MaxLoginAttempts)
		assert.Nil(t, policy.RunnerTokenExpirationInterval)
	})

	t.Run("false is preserved as false", func(t *testing.T) {
		policy := &instanceSettingsPolicy{}
		require.NoError(t, json.Unmarshal([]byte(`{
			"require_personal_access_token_expiry": false,
			"enforce_ci_inbound_job_token_scope_enabled": false
		}`), policy))

		require.NotNil(t, policy.RequirePersonalAccessTokenExpiry)
		assert.False(t, *policy.RequirePersonalAccessTokenExpiry)
		require.NotNil(t, policy.EnforceCIInboundJobTokenScopeEnabled)
		assert.False(t, *policy.EnforceCIInboundJobTokenScopeEnabled)
	})
}

func TestGetInstanceSettingsReadsBothViewsFromOneResponse(t *testing.T) {
	calls := 0
	client, _ := newTestClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		assert.Equal(t, "/api/v4/application/settings", r.URL.Path)
		fmt.Fprint(w, `{
			"id": 1,
			"require_two_factor_authentication": true,
			"allow_runner_registration_token": false,
			"unique_ips_limit_per_user": 7
		}`)
	}))

	settings, policy, err := getInstanceSettings(client)
	require.NoError(t, err)

	assert.Equal(t, 1, calls, "both views must come from a single request")
	assert.True(t, settings.RequireTwoFactorAuthentication)
	require.NotNil(t, policy.AllowRunnerRegistrationToken)
	assert.False(t, *policy.AllowRunnerRegistrationToken)
	require.NotNil(t, policy.UniqueIPsLimitPerUser)
	assert.EqualValues(t, 7, *policy.UniqueIPsLimitPerUser)
}

func TestSetInstanceSettingsPolicyArgsReportsUnreadSettingsAsNull(t *testing.T) {
	// An empty policy is what an instance that reports none of these settings
	// produces. Every field has to land as null; a fabricated false would pass
	// a `settings.adminMode` style assertion without anything being checked.
	args := map[string]*llx.RawData{}
	setInstanceSettingsPolicyArgs(args, &instanceSettingsPolicy{})

	require.NotEmpty(t, args)
	for key, value := range args {
		require.NotNil(t, value, key)
		assert.Nil(t, value.Value, "%s must be null when the instance did not report it", key)
	}
}

func TestSetInstanceSettingsPolicyArgsCoversEveryDecodedSetting(t *testing.T) {
	args := map[string]*llx.RawData{}
	setInstanceSettingsPolicyArgs(args, &instanceSettingsPolicy{})

	assert.Equal(t, reflect.TypeFor[instanceSettingsPolicy]().NumField(), len(args),
		"every setting decoded from the response has to reach the resource, or it is dead schema")
}

func TestInstanceSettingsPolicyDecodesRateLimits(t *testing.T) {
	// Every group gets distinct numbers and alternating enabled flags, so a tag
	// pointing at a neighbouring throttle fails instead of matching by accident.
	payload := []byte(`{
		"throttle_unauthenticated_api_enabled": true,
		"throttle_unauthenticated_api_requests_per_period": 1000,
		"throttle_unauthenticated_api_period_in_seconds": 60,
		"throttle_authenticated_api_enabled": false,
		"throttle_authenticated_api_requests_per_period": 1001,
		"throttle_authenticated_api_period_in_seconds": 61,
		"throttle_unauthenticated_web_enabled": true,
		"throttle_unauthenticated_web_requests_per_period": 1002,
		"throttle_unauthenticated_web_period_in_seconds": 62,
		"throttle_authenticated_web_enabled": false,
		"throttle_authenticated_web_requests_per_period": 1003,
		"throttle_authenticated_web_period_in_seconds": 63,
		"throttle_unauthenticated_git_http_enabled": true,
		"throttle_unauthenticated_git_http_requests_per_period": 1004,
		"throttle_unauthenticated_git_http_period_in_seconds": 64,
		"throttle_authenticated_git_http_enabled": false,
		"throttle_authenticated_git_http_requests_per_period": 1005,
		"throttle_authenticated_git_http_period_in_seconds": 65,
		"throttle_authenticated_mcp_enabled": true,
		"throttle_authenticated_mcp_requests_per_period": 1006,
		"throttle_authenticated_mcp_period_in_seconds": 66,
		"throttle_protected_paths_enabled": false,
		"throttle_protected_paths_requests_per_period": 1007,
		"throttle_protected_paths_period_in_seconds": 67,
		"raw_blob_request_limit": 300,
		"raw_blob_request_limit_unauthenticated": 800,
		"audit_events_api_limit": 200
	}`)

	policy := &instanceSettingsPolicy{}
	require.NoError(t, json.Unmarshal(payload, policy))

	require.NotNil(t, policy.ThrottleUnauthenticatedAPIEnabled)
	assert.Equal(t, true, *policy.ThrottleUnauthenticatedAPIEnabled)
	require.NotNil(t, policy.ThrottleUnauthenticatedAPIRequestsPerPeriod)
	assert.EqualValues(t, 1000, *policy.ThrottleUnauthenticatedAPIRequestsPerPeriod)
	require.NotNil(t, policy.ThrottleUnauthenticatedAPIPeriodInSeconds)
	assert.EqualValues(t, 60, *policy.ThrottleUnauthenticatedAPIPeriodInSeconds)
	require.NotNil(t, policy.ThrottleAuthenticatedAPIEnabled)
	assert.Equal(t, false, *policy.ThrottleAuthenticatedAPIEnabled)
	require.NotNil(t, policy.ThrottleAuthenticatedAPIRequestsPerPeriod)
	assert.EqualValues(t, 1001, *policy.ThrottleAuthenticatedAPIRequestsPerPeriod)
	require.NotNil(t, policy.ThrottleAuthenticatedAPIPeriodInSeconds)
	assert.EqualValues(t, 61, *policy.ThrottleAuthenticatedAPIPeriodInSeconds)
	require.NotNil(t, policy.ThrottleUnauthenticatedWebEnabled)
	assert.Equal(t, true, *policy.ThrottleUnauthenticatedWebEnabled)
	require.NotNil(t, policy.ThrottleUnauthenticatedWebRequestsPerPeriod)
	assert.EqualValues(t, 1002, *policy.ThrottleUnauthenticatedWebRequestsPerPeriod)
	require.NotNil(t, policy.ThrottleUnauthenticatedWebPeriodInSeconds)
	assert.EqualValues(t, 62, *policy.ThrottleUnauthenticatedWebPeriodInSeconds)
	require.NotNil(t, policy.ThrottleAuthenticatedWebEnabled)
	assert.Equal(t, false, *policy.ThrottleAuthenticatedWebEnabled)
	require.NotNil(t, policy.ThrottleAuthenticatedWebRequestsPerPeriod)
	assert.EqualValues(t, 1003, *policy.ThrottleAuthenticatedWebRequestsPerPeriod)
	require.NotNil(t, policy.ThrottleAuthenticatedWebPeriodInSeconds)
	assert.EqualValues(t, 63, *policy.ThrottleAuthenticatedWebPeriodInSeconds)
	require.NotNil(t, policy.ThrottleUnauthenticatedGitHTTPEnabled)
	assert.Equal(t, true, *policy.ThrottleUnauthenticatedGitHTTPEnabled)
	require.NotNil(t, policy.ThrottleUnauthenticatedGitHTTPRequestsPerPeriod)
	assert.EqualValues(t, 1004, *policy.ThrottleUnauthenticatedGitHTTPRequestsPerPeriod)
	require.NotNil(t, policy.ThrottleUnauthenticatedGitHTTPPeriodInSeconds)
	assert.EqualValues(t, 64, *policy.ThrottleUnauthenticatedGitHTTPPeriodInSeconds)
	require.NotNil(t, policy.ThrottleAuthenticatedGitHTTPEnabled)
	assert.Equal(t, false, *policy.ThrottleAuthenticatedGitHTTPEnabled)
	require.NotNil(t, policy.ThrottleAuthenticatedGitHTTPRequestsPerPeriod)
	assert.EqualValues(t, 1005, *policy.ThrottleAuthenticatedGitHTTPRequestsPerPeriod)
	require.NotNil(t, policy.ThrottleAuthenticatedGitHTTPPeriodInSeconds)
	assert.EqualValues(t, 65, *policy.ThrottleAuthenticatedGitHTTPPeriodInSeconds)
	require.NotNil(t, policy.ThrottleAuthenticatedMCPEnabled)
	assert.Equal(t, true, *policy.ThrottleAuthenticatedMCPEnabled)
	require.NotNil(t, policy.ThrottleAuthenticatedMCPRequestsPerPeriod)
	assert.EqualValues(t, 1006, *policy.ThrottleAuthenticatedMCPRequestsPerPeriod)
	require.NotNil(t, policy.ThrottleAuthenticatedMCPPeriodInSeconds)
	assert.EqualValues(t, 66, *policy.ThrottleAuthenticatedMCPPeriodInSeconds)
	require.NotNil(t, policy.ThrottleProtectedPathsEnabled)
	assert.Equal(t, false, *policy.ThrottleProtectedPathsEnabled)
	require.NotNil(t, policy.ThrottleProtectedPathsRequestsPerPeriod)
	assert.EqualValues(t, 1007, *policy.ThrottleProtectedPathsRequestsPerPeriod)
	require.NotNil(t, policy.ThrottleProtectedPathsPeriodInSeconds)
	assert.EqualValues(t, 67, *policy.ThrottleProtectedPathsPeriodInSeconds)
	require.NotNil(t, policy.RawBlobRequestLimit)
	assert.EqualValues(t, 300, *policy.RawBlobRequestLimit)
	require.NotNil(t, policy.RawBlobRequestLimitUnauthenticated)
	assert.EqualValues(t, 800, *policy.RawBlobRequestLimitUnauthenticated)
	require.NotNil(t, policy.AuditEventsAPILimit)
	assert.EqualValues(t, 200, *policy.AuditEventsAPILimit)
}

func TestInstanceSettingsPolicyKeepsUnreportedRateLimitsNull(t *testing.T) {
	// The Git HTTP throttles arrived in GitLab 17.0 and 18.1 and the MCP
	// throttle in 19.5. An older instance omits them, and that must not read as
	// "throttle switched off" or "limit 0".
	policy := &instanceSettingsPolicy{}
	require.NoError(t, json.Unmarshal([]byte(`{"id":1,"throttle_unauthenticated_api_enabled":false}`), policy))

	require.NotNil(t, policy.ThrottleUnauthenticatedAPIEnabled)
	assert.False(t, *policy.ThrottleUnauthenticatedAPIEnabled)
	assert.Nil(t, policy.ThrottleAuthenticatedMCPEnabled)
	assert.Nil(t, policy.ThrottleAuthenticatedMCPRequestsPerPeriod)
	assert.Nil(t, policy.ThrottleUnauthenticatedGitHTTPEnabled)
	assert.Nil(t, policy.ThrottleAuthenticatedGitHTTPPeriodInSeconds)
	assert.Nil(t, policy.RawBlobRequestLimitUnauthenticated)
	assert.Nil(t, policy.AuditEventsAPILimit)
}

func TestSetInstanceSettingsPolicyArgsCarriesReportedValues(t *testing.T) {
	enabled, disabled := true, false
	lifetime := int64(30)

	args := map[string]*llx.RawData{}
	setInstanceSettingsPolicyArgs(args, &instanceSettingsPolicy{
		AllowRunnerRegistrationToken:         &enabled,
		EnforceCIInboundJobTokenScopeEnabled: &disabled,
		MaxPersonalAccessTokenLifetime:       &lifetime,
	})

	assert.Equal(t, true, args["allowRunnerRegistrationToken"].Value)
	assert.Equal(t, false, args["enforceCiInboundJobTokenScopeEnabled"].Value)
	assert.Equal(t, int64(30), args["maxPersonalAccessTokenLifetime"].Value)
	assert.Nil(t, args["adminMode"].Value, "a neighbouring unreported setting stays null")

	requests, period := int64(600), int64(60)
	args = map[string]*llx.RawData{}
	setInstanceSettingsPolicyArgs(args, &instanceSettingsPolicy{
		ThrottleAuthenticatedMCPEnabled:           &enabled,
		ThrottleAuthenticatedMCPRequestsPerPeriod: &requests,
		ThrottleAuthenticatedMCPPeriodInSeconds:   &period,
	})
	assert.Equal(t, true, args["throttleAuthenticatedMcpEnabled"].Value)
	assert.Equal(t, int64(600), args["throttleAuthenticatedMcpRequestsPerPeriod"].Value)
	assert.Equal(t, int64(60), args["throttleAuthenticatedMcpPeriodInSeconds"].Value)
	assert.Nil(t, args["throttleAuthenticatedApiEnabled"].Value, "a neighbouring unreported throttle stays null")
}

//
// Project CI/CD policy decoding
//

func TestProjectCIPolicyDecode(t *testing.T) {
	t.Run("attributes present", func(t *testing.T) {
		ci := &projectCIPolicy{}
		require.NoError(t, json.Unmarshal([]byte(`{
			"ci_id_token_sub_claim_components": ["project_path", "ref_type", "ref", "environment"],
			"ci_allow_fork_pipelines_to_run_in_parent_project": true
		}`), ci))

		assert.Equal(t, []string{"project_path", "ref_type", "ref", "environment"}, ci.IDTokenSubClaimComponents)
		require.NotNil(t, ci.AllowForkPipelinesToRunInParent)
		assert.True(t, *ci.AllowForkPipelinesToRunInParent)
	})

	t.Run("attributes withheld from a non-maintainer", func(t *testing.T) {
		// GitLab drops the CI/CD block from the project payload when the token
		// is below Maintainer. Reporting false there would claim the fork
		// pipeline path is closed on a project nobody actually checked.
		ci := &projectCIPolicy{}
		require.NoError(t, json.Unmarshal([]byte(`{"id":7,"name":"web"}`), ci))

		assert.Nil(t, ci.IDTokenSubClaimComponents)
		assert.Nil(t, ci.AllowForkPipelinesToRunInParent)
	})

	t.Run("fork pipelines explicitly disallowed", func(t *testing.T) {
		ci := &projectCIPolicy{}
		require.NoError(t, json.Unmarshal([]byte(`{"ci_allow_fork_pipelines_to_run_in_parent_project": false}`), ci))

		require.NotNil(t, ci.AllowForkPipelinesToRunInParent)
		assert.False(t, *ci.AllowForkPipelinesToRunInParent)
	})
}

//
// Hook token presence
//

func TestDecodeHooksPairsTokenPresenceWithEachHook(t *testing.T) {
	raw := []json.RawMessage{
		json.RawMessage(`{"id":1,"url":"https://one.example.com","token_present":true}`),
		json.RawMessage(`{"id":2,"url":"https://two.example.com","token_present":false}`),
		json.RawMessage(`{"id":3,"url":"https://three.example.com"}`),
	}

	hooks, presence, err := decodeHooks[gitlab.ProjectHook](raw)
	require.NoError(t, err)
	require.Len(t, hooks, 3)
	require.Len(t, presence, 3)

	assert.Equal(t, "https://one.example.com", hooks[0].URL)
	require.NotNil(t, presence[0].TokenPresent)
	assert.True(t, *presence[0].TokenPresent)

	assert.Equal(t, "https://two.example.com", hooks[1].URL)
	require.NotNil(t, presence[1].TokenPresent)
	assert.False(t, *presence[1].TokenPresent, "a hook with no secret token must read false, not null")

	assert.Equal(t, "https://three.example.com", hooks[2].URL)
	assert.Nil(t, presence[2].TokenPresent,
		"an instance that does not report token_present must read null, not 'no token configured'")
}

func TestDecodeHooksKeepsUnreportedRepositoryUpdateEventsNull(t *testing.T) {
	// The group webhook field of this name shipped as a permanent false for
	// exactly this reason, so the system hook version is decoded as a pointer.
	raw := []json.RawMessage{
		json.RawMessage(`{"id":1,"repository_update_events":true}`),
		json.RawMessage(`{"id":2,"repository_update_events":false}`),
		json.RawMessage(`{"id":3}`),
	}

	_, presence, err := decodeHooks[gitlab.Hook](raw)
	require.NoError(t, err)
	require.Len(t, presence, 3)

	require.NotNil(t, presence[0].RepositoryUpdateEvents)
	assert.True(t, *presence[0].RepositoryUpdateEvents)
	require.NotNil(t, presence[1].RepositoryUpdateEvents)
	assert.False(t, *presence[1].RepositoryUpdateEvents)
	assert.Nil(t, presence[2].RepositoryUpdateEvents,
		"a hook tier that does not carry the attribute must read null, not 'trigger switched off'")
}

func TestDecodeHooksKeepsUnreportedSigningTokenPresenceNull(t *testing.T) {
	raw := []json.RawMessage{
		json.RawMessage(`{"id":1,"signing_token_present":true}`),
		json.RawMessage(`{"id":2,"signing_token_present":false}`),
		json.RawMessage(`{"id":3}`),
	}

	_, presence, err := decodeHooks[gitlab.Hook](raw)
	require.NoError(t, err)
	require.Len(t, presence, 3)

	require.NotNil(t, presence[0].SigningTokenPresent)
	assert.True(t, *presence[0].SigningTokenPresent)
	require.NotNil(t, presence[1].SigningTokenPresent)
	assert.False(t, *presence[1].SigningTokenPresent, "a hook with no signing token must read false, not null")
	assert.Nil(t, presence[2].SigningTokenPresent,
		"an instance that does not report signing_token_present must read null, not 'payloads unsigned'")
}

func TestDecodeSystemHookDeliveryHealthAndFilters(t *testing.T) {
	raw := []json.RawMessage{
		json.RawMessage(`{
			"id": 4,
			"alert_status": "temporarily_disabled",
			"disabled_until": "2026-09-28T12:00:00Z",
			"branch_filter_strategy": "wildcard",
			"push_events_branch_filter": "release/*",
			"custom_webhook_template": "{\"event\":\"{{object_kind}}\"}",
			"custom_headers": [{"key": "X-Audit-Source", "value": "gitlab"}]
		}`),
		json.RawMessage(`{"id": 5, "alert_status": "executable"}`),
	}

	hooks, _, err := decodeHooks[gitlab.Hook](raw)
	require.NoError(t, err)
	require.Len(t, hooks, 2)

	paused := hooks[0]
	assert.Equal(t, "temporarily_disabled", paused.AlertStatus)
	require.NotNil(t, paused.DisabledUntil)
	assert.Equal(t, time.Date(2026, 9, 28, 12, 0, 0, 0, time.UTC), paused.DisabledUntil.UTC())
	assert.Equal(t, "wildcard", paused.BranchFilterStrategy)
	assert.Equal(t, "release/*", paused.PushEventsBranchFilter)
	assert.Equal(t, `{"event":"{{object_kind}}"}`, paused.CustomWebhookTemplate)
	require.Len(t, paused.CustomHeaders, 1)
	assert.Equal(t, "X-Audit-Source", paused.CustomHeaders[0].Key)
	assert.Equal(t, "gitlab", paused.CustomHeaders[0].Value)

	healthy := hooks[1]
	assert.Equal(t, "executable", healthy.AlertStatus)
	assert.Nil(t, healthy.DisabledUntil, "a hook that is not paused must have a null disabledUntil, not year 1")
	assert.Empty(t, healthy.CustomHeaders)
}

func TestDecodeHooksWorksForEveryHookTier(t *testing.T) {
	raw := []json.RawMessage{json.RawMessage(`{"id":9,"url":"https://hook.example.com","token_present":true}`)}

	systemHooks, systemPresence, err := decodeHooks[gitlab.Hook](raw)
	require.NoError(t, err)
	require.Len(t, systemHooks, 1)
	assert.EqualValues(t, 9, systemHooks[0].ID)
	require.NotNil(t, systemPresence[0].TokenPresent)
	assert.True(t, *systemPresence[0].TokenPresent)

	groupHooks, groupPresence, err := decodeHooks[gitlab.GroupHook](raw)
	require.NoError(t, err)
	require.Len(t, groupHooks, 1)
	assert.EqualValues(t, 9, groupHooks[0].ID)
	require.NotNil(t, groupPresence[0].TokenPresent)
	assert.True(t, *groupPresence[0].TokenPresent)
}

func TestDecodeHooksRejectsMalformedElements(t *testing.T) {
	_, _, err := decodeHooks[gitlab.ProjectHook]([]json.RawMessage{json.RawMessage(`{"id":`)})
	assert.Error(t, err)
}

//
// OAuth application redirect URIs
//

func TestSplitRedirectURIs(t *testing.T) {
	for _, tc := range []struct {
		name     string
		callback string
		expected []any
	}{
		{"single uri", "https://app.example.com/callback", []any{"https://app.example.com/callback"}},
		{
			"several uris",
			"https://app.example.com/callback\nhttps://staging.example.com/callback",
			[]any{"https://app.example.com/callback", "https://staging.example.com/callback"},
		},
		{
			"carriage returns and blank lines",
			"https://app.example.com/callback\r\n\r\nhttps://other.example.com/cb\r\n",
			[]any{"https://app.example.com/callback", "https://other.example.com/cb"},
		},
		{"surrounding whitespace", "  https://app.example.com/callback  ", []any{"https://app.example.com/callback"}},
		{"no callback configured", "", []any{}},
		{"only whitespace", "\n  \n", []any{}},
		{"wildcard entry is reported verbatim", "https://*.example.com/cb", []any{"https://*.example.com/cb"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.expected, splitRedirectURIs(tc.callback))
		})
	}
}

//
// Pagination
//

func TestNextPage(t *testing.T) {
	resp := func(next int64) *gitlab.Response {
		return &gitlab.Response{Response: &http.Response{StatusCode: 200}, NextPage: next}
	}

	assert.EqualValues(t, 2, nextPage(resp(2), 1), "a page that advances continues the walk")
	assert.EqualValues(t, 0, nextPage(resp(0), 3), "no next page ends the walk")
	assert.EqualValues(t, 0, nextPage(resp(2), 2), "a repeated page number ends the walk")
	assert.EqualValues(t, 0, nextPage(resp(1), 4), "a rewound page number ends the walk")
	assert.EqualValues(t, 0, nextPage(nil, 1), "no response ends the walk")
}

func TestListRawPagesWalksEveryPage(t *testing.T) {
	client, _ := newTestClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		page, _ := strconv.Atoi(r.URL.Query().Get("page"))
		if page == 0 {
			page = 1
		}
		if page < 3 {
			w.Header().Set("X-Next-Page", strconv.Itoa(page+1))
		}
		fmt.Fprintf(w, `[{"id":%d}]`, page)
	}))

	raw, _, err := listRawPages(client, "hooks", 1)
	require.NoError(t, err)
	require.Len(t, raw, 3)
	assert.JSONEq(t, `{"id":1}`, string(raw[0]))
	assert.JSONEq(t, `{"id":3}`, string(raw[2]))
}

func TestListRawPagesStopsOnAStuckCursor(t *testing.T) {
	// An endpoint that ignores the page parameter and keeps advertising the
	// same next page would otherwise repeat one page until the process dies.
	calls := 0
	client, _ := newTestClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		w.Header().Set("X-Next-Page", "2")
		fmt.Fprint(w, `[{"id":1}]`)
	}))

	raw, _, err := listRawPages(client, "hooks", 1)
	require.NoError(t, err)
	assert.Equal(t, 2, calls, "the walk must stop once the page number stops advancing")
	assert.Len(t, raw, 2)
}

func TestListRawPagesSurfacesTheResponseOnError(t *testing.T) {
	client, _ := newTestClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusForbidden)
		fmt.Fprint(w, `{"message":"403 Forbidden"}`)
	}))

	raw, resp, err := listRawPages(client, "hooks", 1)
	require.Error(t, err)
	assert.Nil(t, raw)
	require.NotNil(t, resp)
	assert.Equal(t, http.StatusForbidden, resp.StatusCode)
}

func TestInstanceSettingsPolicyDecodesAccessAndLifecycleSettings(t *testing.T) {
	// Synthetic: attribute names from the GitLab application settings API. The
	// booleans alternate and the numbers differ so a tag on the wrong field
	// fails. No target showed these values.
	payload := []byte(`{
		"restricted_visibility_levels": ["public"],
		"disable_personal_access_tokens": true,
		"max_ssh_key_lifetime": 365,
		"prevent_merge_requests_author_approval": false,
		"prevent_merge_requests_committers_approval": true,
		"email_confirmation_setting": "hard",
		"user_default_external": false,
		"delete_unconfirmed_users": true,
		"unconfirmed_users_delete_after_days": 7,
		"lock_memberships_to_ldap": false,
		"lock_memberships_to_saml": true,
		"allow_group_owners_to_manage_ldap": false,
		"valid_runner_registrars": ["group"],
		"dns_rebinding_protection_enabled": true,
		"outbound_local_requests_whitelist": ["10.0.0.5", "internal.example.com"],
		"enforce_terms": false,
		"disable_admin_oauth_scopes": true,
		"user_oauth_applications": false,
		"inactive_resource_access_tokens_delete_after_days": 30,
		"default_project_deletion_protection": true,
		"allow_project_creation_for_guest_and_below": false,
		"project_export_enabled": true,
		"bulk_import_enabled": false,
		"silent_admin_exports_enabled": true,
		"secret_push_protection_available": false,
		"disable_feed_token": true,
		"globally_allowed_ips": "10.0.0.0/8, 192.168.1.1",
		"allow_all_integrations": false,
		"allowed_integrations": ["jira", "slack"],
		"default_branch_protection_defaults": {
			"allowed_to_push": [{"access_level": 40}],
			"allow_force_push": false,
			"allowed_to_merge": [{"access_level": 30}],
			"developer_can_initial_push": true
		}
	}`)

	policy := &instanceSettingsPolicy{}
	require.NoError(t, json.Unmarshal(payload, policy))
	args := map[string]*llx.RawData{}
	setInstanceSettingsPolicyArgs(args, policy)

	expected := map[string]any{
		"restrictedVisibilityLevels":                  []any{"public"},
		"disablePersonalAccessTokens":                 true,
		"maxSshKeyLifetime":                           int64(365),
		"preventMergeRequestsAuthorApproval":          false,
		"preventMergeRequestsCommittersApproval":      true,
		"emailConfirmationSetting":                    "hard",
		"userDefaultExternal":                         false,
		"deleteUnconfirmedUsers":                      true,
		"unconfirmedUsersDeleteAfterDays":             int64(7),
		"lockMembershipsToLdap":                       false,
		"lockMembershipsToSaml":                       true,
		"allowGroupOwnersToManageLdap":                false,
		"validRunnerRegistrars":                       []any{"group"},
		"dnsRebindingProtectionEnabled":               true,
		"outboundLocalRequestsAllowlist":              []any{"10.0.0.5", "internal.example.com"},
		"enforceTerms":                                false,
		"disableAdminOauthScopes":                     true,
		"userOauthApplications":                       false,
		"inactiveResourceAccessTokensDeleteAfterDays": int64(30),
		"defaultProjectDeletionProtection":            true,
		"allowProjectCreationForGuestAndBelow":        false,
		"projectExportEnabled":                        true,
		"bulkImportEnabled":                           false,
		"silentAdminExportsEnabled":                   true,
		"secretPushProtectionAvailable":               false,
		"disableFeedToken":                            true,
		"globallyAllowedIps":                          []any{"10.0.0.0/8", "192.168.1.1"},
		"allowAllIntegrations":                        false,
		"allowedIntegrations":                         []any{"jira", "slack"},
		"defaultBranchProtection": map[string]any{
			"allowForcePush":            false,
			"developerCanInitialPush":   true,
			"codeOwnerApprovalRequired": false,
			"allowedToPush":             []any{int64(40)},
			"allowedToMerge":            []any{int64(30)},
		},
	}
	for key, want := range expected {
		require.Contains(t, args, key)
		assert.Equal(t, want, args[key].Value, key)
	}
}

func TestInstanceSettingsPolicyKeepsUnreportedListsNull(t *testing.T) {
	// Synthetic: an older release that sends none of the newer settings, and
	// one that sends empty lists.
	args := map[string]*llx.RawData{}
	setInstanceSettingsPolicyArgs(args, &instanceSettingsPolicy{})
	for _, key := range []string{"restrictedVisibilityLevels", "validRunnerRegistrars", "outboundLocalRequestsAllowlist", "globallyAllowedIps", "allowedIntegrations", "defaultBranchProtection"} {
		assert.Nil(t, args[key].Value, "%s must be null when the instance did not report it", key)
	}

	policy := &instanceSettingsPolicy{}
	require.NoError(t, json.Unmarshal([]byte(`{"restricted_visibility_levels": [], "globally_allowed_ips": ""}`), policy))
	args = map[string]*llx.RawData{}
	setInstanceSettingsPolicyArgs(args, policy)
	assert.Equal(t, []any{}, args["restrictedVisibilityLevels"].Value, "a reported empty list means no level is restricted")
	assert.Equal(t, []any{}, args["globallyAllowedIps"].Value)
}

func TestDecodeHooksKeepsUnreportedDeployTokenEventsNull(t *testing.T) {
	// Synthetic: project hooks from a release with and without the attribute.
	raw := []json.RawMessage{
		json.RawMessage(`{"id":1,"resource_deploy_token_events":true}`),
		json.RawMessage(`{"id":2,"resource_deploy_token_events":false}`),
		json.RawMessage(`{"id":3}`),
	}

	_, presence, err := decodeHooks[gitlab.ProjectHook](raw)
	require.NoError(t, err)
	require.Len(t, presence, 3)

	require.NotNil(t, presence[0].ResourceDeployTokenEvents)
	assert.True(t, *presence[0].ResourceDeployTokenEvents)
	require.NotNil(t, presence[1].ResourceDeployTokenEvents)
	assert.False(t, *presence[1].ResourceDeployTokenEvents)
	assert.Nil(t, presence[2].ResourceDeployTokenEvents,
		"a release that does not carry the attribute must read null, not 'trigger switched off'")
}

func TestInstanceSettingsPolicyDecodesEndpointRateLimits(t *testing.T) {
	// Synthetic: attribute names from the GitLab application settings API
	// (client-go v3.70.0 Settings tags); no live instance was read. Every
	// attribute gets a distinct value, so a tag or arg pointing at a neighbour
	// fails instead of matching by accident.
	cases := []struct {
		attribute string
		field     string
		value     int64
	}{
		{"system_hooks_create_limit", "systemHooksCreateLimit", 101},
		{"group_hooks_create_limit", "groupHooksCreateLimit", 102},
		{"project_hooks_create_limit", "projectHooksCreateLimit", 103},
		{"members_delete_limit", "membersDeleteLimit", 104},
		{"runner_manager_creation_limit", "runnerManagerCreationLimit", 105},
		{"project_relations_export_limit", "projectRelationsExportLimit", 106},
		{"project_relations_export_download_limit", "projectRelationsExportDownloadLimit", 107},
		{"group_relations_export_limit", "groupRelationsExportLimit", 108},
		{"group_relations_export_download_limit", "groupRelationsExportDownloadLimit", 109},
		{"project_repositories_blame_limit", "projectRepositoriesBlameLimit", 110},
		{"project_repositories_blame_unauthenticated_limit", "projectRepositoriesBlameUnauthenticatedLimit", 111},
		{"github_gists_import_limit", "githubGistsImportLimit", 112},
		{"groups_api_limit", "groupsApiLimit", 113},
		{"group_api_limit", "groupApiLimit", 114},
		{"group_projects_api_limit", "groupProjectsApiLimit", 115},
		{"group_invited_groups_api_limit", "groupInvitedGroupsApiLimit", 116},
		{"group_shared_groups_api_limit", "groupSharedGroupsApiLimit", 117},
		{"group_archive_unarchive_api_limit", "groupArchiveUnarchiveApiLimit", 118},
		{"projects_api_limit", "projectsApiLimit", 119},
		{"project_api_limit", "projectApiLimit", 120},
		{"project_members_api_limit", "projectMembersApiLimit", 121},
		{"project_invited_groups_api_limit", "projectInvitedGroupsApiLimit", 122},
		{"user_projects_api_limit", "userProjectsApiLimit", 123},
		{"user_contributed_projects_api_limit", "userContributedProjectsApiLimit", 124},
		{"user_starred_projects_api_limit", "userStarredProjectsApiLimit", 125},
		{"create_organization_api_limit", "createOrganizationApiLimit", 126},
		{"notes_create_limit", "notesCreateLimit", 127},
		{"notes_update_limit", "notesUpdateLimit", 128},
		{"discussions_resolve_limit", "discussionsResolveLimit", 129},
		{"draft_notes_create_limit", "draftNotesCreateLimit", 130},
		{"merge_requests_create_limit", "mergeRequestsCreateLimit", 131},
		{"job_cancel_limit_per_user_project", "jobCancelLimitPerUserProject", 0},
	}

	payload := map[string]any{}
	for _, c := range cases {
		payload[c.attribute] = c.value
	}
	raw, err := json.Marshal(payload)
	require.NoError(t, err)

	policy := &instanceSettingsPolicy{}
	require.NoError(t, json.Unmarshal(raw, policy))
	args := map[string]*llx.RawData{}
	setInstanceSettingsPolicyArgs(args, policy)

	for _, c := range cases {
		require.Contains(t, args, c.field)
		assert.Equal(t, c.value, args[c.field].Value, "%s from %s", c.field, c.attribute)
	}
}

func TestInstanceSettingsPolicyMemberPromotionManagement(t *testing.T) {
	// Synthetic: the attribute name GitLab reports; no live instance was read.
	for _, want := range []bool{true, false} {
		policy := &instanceSettingsPolicy{}
		require.NoError(t, json.Unmarshal([]byte(`{"enable_member_promotion_management":`+strconv.FormatBool(want)+`}`), policy))
		args := map[string]*llx.RawData{}
		setInstanceSettingsPolicyArgs(args, policy)
		assert.Equal(t, want, args["memberPromotionManagementEnabled"].Value)
	}

	// Synthetic: Free, Premium, and older instances omit the attribute.
	args := map[string]*llx.RawData{}
	setInstanceSettingsPolicyArgs(args, &instanceSettingsPolicy{})
	assert.Nil(t, args["memberPromotionManagementEnabled"].Value,
		"an instance that does not report the setting must read null, not 'approval not required'")
}

func TestInstanceSettingsPolicyNotesCreateLimitAllowlist(t *testing.T) {
	cases := []struct {
		name    string
		payload string
		want    any
	}{
		// Synthetic: the separators GitLab's settings API documents for the raw form.
		{"comma separated", `{"notes_create_limit_allowlist_raw":"alice,bob"}`, []any{"alice", "bob"}},
		{"newline separated", `{"notes_create_limit_allowlist_raw":"alice\nbob\n"}`, []any{"alice", "bob"}},
		{"mixed with spaces", `{"notes_create_limit_allowlist_raw":" alice, bob\r\ncarol  dave "}`, []any{"alice", "bob", "carol", "dave"}},
		// Synthetic: an allowlist that exempts no one.
		{"empty", `{"notes_create_limit_allowlist_raw":""}`, []any{}},
		// Synthetic: an instance that does not report the setting.
		{"absent", `{}`, nil},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			policy := &instanceSettingsPolicy{}
			require.NoError(t, json.Unmarshal([]byte(c.payload), policy))
			args := map[string]*llx.RawData{}
			setInstanceSettingsPolicyArgs(args, policy)
			assert.Equal(t, c.want, args["notesCreateLimitAllowlist"].Value)
		})
	}
}
