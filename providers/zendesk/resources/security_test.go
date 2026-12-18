// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"encoding/json"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Synthetic: from the Show Security Settings example in
// https://developer.zendesk.com/api-reference/ticketing/account-configuration/security_settings/
const securitySettingsJSON = `{
  "security_settings": {
    "admins_can_set_user_passwords": false,
    "agent_session_timeout": 480,
    "assumable": true,
    "assumable_account_type": false,
    "assumption_duration": "day",
    "assumption_expiration": "2025-10-10T12:12:12Z",
    "authentication": {
      "agent": {
        "enforce_sso": false,
        "google_login": false,
        "office_365_allowed_tids": "",
        "office_365_enforce_tid": false,
        "office_365_login": false,
        "password": {
          "disallow_local_part_from_email": false,
          "failed_attempts_allowed": 10,
          "is_available": true,
          "max_sequence": null,
          "password_complexity": 0,
          "password_duration": 0,
          "password_history_length": 0,
          "password_in_mixed_case": false,
          "password_length": 5
        },
        "primary_external_auth": null,
        "remote_bypass": 2,
        "remote_bypass_name": "admins",
        "remote_login": false,
        "security_policy_id": 350,
        "security_policy_name": "recommended",
        "sso_auto_redirect": false,
        "zendesk_login": true
      },
      "end_user": {
        "enforce_sso": false,
        "facebook_login": false,
        "google_login": false,
        "office_365_login": false,
        "primary_external_auth": null,
        "remote_login": false,
        "security_policy_id": 350,
        "security_policy_name": "recommended",
        "sso_auto_redirect": false,
        "two_factor_allowed_frequency": "every_login",
        "two_factor_allowed_methods": ["authenticator", "email"],
        "two_factor_restrict_to_primary_email": false,
        "zendesk_login": true
      }
    },
    "csp_blocking_enabled": true,
    "email_agent_when_sensitive_fields_changed": true,
    "end_user_session_timeout": 480,
    "ip": {
      "enable_agent_ip_restrictions": false,
      "ip_ranges": "127.0.0.1 127.0.0.2",
      "ip_restriction_enabled": true
    },
    "maximum_session_duration": 720,
    "maximum_session_duration_enabled": true,
    "mobile_app_access": true,
    "mobile_app_session_timeout": 300,
    "two_factor_last_update": "2025-09-08T18:12:19Z"
  }
}`

// Synthetic: from the List Remote Authentications example in
// https://developer.zendesk.com/api-reference/ticketing/account-configuration/remote_authentications/
const remoteAuthenticationsJSON = `{
  "remote_authentications": [
    {
      "agent": false, "agent_primary": false, "auth_mode": 3, "auth_mode_name": "jwt",
      "can_display_button_to_end_users": false, "can_display_button_to_team_members": false,
      "end_user": true, "end_user_primary": false, "id": 1234, "ip_ranges": null,
      "is_active": true, "label": "MyJWT",
      "masked_secret": "16egqn******************************************",
      "name": "JWT Provider", "priority": 1,
      "remote_login_url": "https://example.com/jwt/login",
      "remote_logout_url": "https://example.zendesk.com/jwt/logout",
      "update_external_ids": false
    },
    {
      "agent": false, "agent_primary": false, "auth_mode": 2, "auth_mode_name": "saml",
      "can_display_button_to_end_users": false, "can_display_button_to_team_members": false,
      "end_user": false, "end_user_primary": false,
      "fingerprint": "asdfghasdfgasdfgasdfgasdfgasdfgasdfgasdfg",
      "id": 5678, "ip_ranges": null, "is_active": false, "label": "MySAML",
      "name": "SAML Provider", "priority": 2,
      "remote_login_url": "https://example.com/saml/login",
      "remote_logout_url": "https://example.zendesk.com/saml/logout"
    },
    {
      "agent": false, "agent_primary": false, "auth_flow": "PKCE", "auth_mode": 4, "auth_mode_name": "oidc",
      "auth_url": "https://example.com/auth", "auto_discovery": false,
      "can_display_button_to_end_users": true, "can_display_button_to_team_members": true,
      "client_id": "abcdef", "end_user": false, "end_user_primary": false, "id": 9012,
      "ip_ranges": null, "is_active": false, "issuer_url": "https://example.com/issuer",
      "jwks_url": "https://example.com/jwks", "label": "MyOIDC",
      "masked_client_secret": "SRT2hj******************************************",
      "name": "OIDC", "priority": 1, "remote_login_url": "", "remote_logout_url": "",
      "scope": "openid email", "token_url": "https://example.com/token",
      "user_info_url": "https://example.com/user"
    }
  ]
}`

// Synthetic: sections and keys from the Show Settings example in
// https://developer.zendesk.com/api-reference/ticketing/account-configuration/account_settings/
// (api_token_access is the string "true" there); other values are illustrative.
const accountSettingsJSON = `{
  "settings": {
    "api": {"accepted_api_agreement": true, "api_password_access_end_users": false, "api_token_access": "true"},
    "agents": {"agent_workspace": true, "idle_timeout_enabled": false},
    "tickets": {"private_attachments": true},
    "email": {"email_sender_authentication": false},
    "lotus": {"pod_id": 999, "prefer_lotus": true, "reporting": true}
  }
}`

// Synthetic: the securitySettingsJSON fixture.
func TestSecuritySettingsFromDocExample(t *testing.T) {
	runtime, _ := newTestRuntime(t, map[string]string{"/api/v2/security_settings": securitySettingsJSON})
	root := testRoot(t, runtime)

	sec := root.GetSecurity()
	require.NoError(t, sec.Error)
	s := sec.Data

	assert.False(t, s.AdminsCanSetUserPasswords.Data)
	assert.Equal(t, int64(480), s.TeamMemberSessionTimeoutMinutes.Data)
	assert.Equal(t, int64(480), s.EndUserSessionTimeoutMinutes.Data)
	assert.True(t, s.MaximumSessionDurationEnabled.Data)
	assert.Equal(t, int64(720), s.MaximumSessionDurationMinutes.Data)
	assert.Equal(t, int64(300), s.MobileAppSessionTimeoutMinutes.Data)
	assert.Equal(t, "day", s.AssumptionDuration.Data)
	require.NotNil(t, s.AssumptionExpiresAt.Data)
	assert.Equal(t, "2025-10-10T12:12:12Z", s.AssumptionExpiresAt.Data.UTC().Format("2006-01-02T15:04:05Z"))
	assert.True(t, s.CspBlockingEnabled.Data)
	assert.True(t, s.IpRestrictionEnabled.Data)
	assert.False(t, s.IpRestrictionTeamMembersOnly.Data)
	assert.Equal(t, []any{"127.0.0.1", "127.0.0.2"}, s.IpRanges.Data)

	agent := s.TeamMemberAuthentication.Data
	require.NotNil(t, agent)
	assert.Equal(t, "teamMember", agent.Audience.Data)
	assert.Equal(t, "recommended", agent.PasswordSecurityPolicy.Data)
	assert.Equal(t, int64(350), agent.PasswordSecurityLevel.Data)
	assert.True(t, agent.ZendeskLoginAllowed.Data)
	assert.False(t, agent.SsoRequired.Data)
	assert.Equal(t, "admins", agent.RemoteBypass.Data)
	assert.Equal(t, int64(5), agent.PasswordMinLength.Data)
	assert.Equal(t, int64(10), agent.FailedAttemptsAllowed.Data)
	assert.Equal(t, "none", agent.PasswordComplexity.Data)
	assert.True(t, agent.MaxSequence.IsNull(), "max_sequence null means no limit")
	assert.True(t, agent.PrimaryExternalAuth.IsNull())
	assert.True(t, agent.TwoFactorRequired.IsNull(), "absent from the example, so null rather than false")
	assert.Empty(t, agent.Office365AllowedTenantIds.Data)

	endUser := s.EndUserAuthentication.Data
	require.NotNil(t, endUser)
	assert.Equal(t, "endUser", endUser.Audience.Data)
	assert.Equal(t, []any{"authenticator", "email"}, endUser.TwoFactorAllowedMethods.Data)
	assert.Equal(t, "every_login", endUser.TwoFactorAllowedFrequency.Data)
	assert.False(t, endUser.FacebookLoginAllowed.Data)
	assert.True(t, endUser.PasswordMinLength.IsNull(), "end users have no custom password policy")
	assert.True(t, endUser.RemoteBypass.IsNull())
	assert.NotEqual(t, agent.__id, endUser.__id)
}

// Synthetic: the API leaving out an audience; no target showed this.
func TestSecuritySettingsMissingAudienceIsNull(t *testing.T) {
	runtime, _ := newTestRuntime(t, map[string]string{
		"/api/v2/security_settings": `{"security_settings":{"agent_session_timeout":60}}`,
	})
	s := testRoot(t, runtime).GetSecurity()
	require.NoError(t, s.Error)
	assert.True(t, s.Data.TeamMemberAuthentication.IsNull())
	assert.True(t, s.Data.EndUserAuthentication.IsNull())
	assert.True(t, s.Data.IpRestrictionEnabled.IsNull())
}

// Synthetic: every documented complexity level, an unknown one and an absent one.
func TestPasswordComplexityName(t *testing.T) {
	lvl := func(n int64) *int64 { return &n }
	assert.Equal(t, "none", *passwordComplexityName(lvl(0)))
	assert.Equal(t, "numbers", *passwordComplexityName(lvl(1)))
	assert.Equal(t, "numbers_and_special_characters", *passwordComplexityName(lvl(2)))
	assert.Equal(t, "7", *passwordComplexityName(lvl(7)), "an unknown level keeps its number")
	assert.Nil(t, passwordComplexityName(nil))
}

// Synthetic: remote_bypass values with and without a name.
func TestRemoteBypassName(t *testing.T) {
	one, two, nine := int64(1), int64(2), int64(9)
	named := "owner"
	assert.Equal(t, "owner", *(&authenticationRecord{RemoteBypass: &one}).remoteBypassName())
	assert.Equal(t, "admins", *(&authenticationRecord{RemoteBypass: &two}).remoteBypassName())
	assert.Equal(t, "owner", *(&authenticationRecord{RemoteBypass: &two, RemoteBypassName: &named}).remoteBypassName())
	assert.Nil(t, (&authenticationRecord{RemoteBypass: &nine}).remoteBypassName())
	assert.Nil(t, (&authenticationRecord{}).remoteBypassName())
}

// Synthetic: the remoteAuthenticationsJSON fixture.
func TestRemoteAuthenticationsFromDocExample(t *testing.T) {
	runtime, _ := newTestRuntime(t, map[string]string{"/api/v2/remote_authentications": remoteAuthenticationsJSON})
	list := testRoot(t, runtime).GetRemoteAuthentications()
	require.NoError(t, list.Error)
	require.Len(t, list.Data, 3)

	jwt := list.Data[0].(*mqlZendeskRemoteAuthentication)
	assert.Equal(t, int64(1234), jwt.Id.Data)
	assert.Equal(t, "jwt", jwt.AuthMode.Data)
	assert.True(t, jwt.Active.Data)
	assert.True(t, jwt.UsedByEndUsers.Data)
	assert.False(t, jwt.UsedByTeamMembers.Data)
	assert.Empty(t, jwt.IpRanges.Data)
	assert.True(t, jwt.Fingerprint.IsNull())

	saml := list.Data[1].(*mqlZendeskRemoteAuthentication)
	assert.Equal(t, "saml", saml.AuthMode.Data)
	assert.Equal(t, "asdfghasdfgasdfgasdfgasdfgasdfgasdfgasdfg", saml.Fingerprint.Data)
	assert.Equal(t, int64(2), saml.Priority.Data)

	oidc := list.Data[2].(*mqlZendeskRemoteAuthentication)
	assert.Equal(t, "oidc", oidc.AuthMode.Data)
	assert.Equal(t, "PKCE", oidc.AuthFlow.Data)
	assert.Equal(t, []any{"openid", "email"}, oidc.Scopes.Data)
	assert.Equal(t, "https://example.com/issuer", oidc.IssuerUrl.Data)
	assert.True(t, oidc.CanDisplayButtonToTeamMembers.Data)
}

// The decoder must not keep the masked JWT shared secret or OIDC client secret.
// Synthetic: the remoteAuthenticationsJSON fixture, which carries masked secrets.
func TestRemoteAuthenticationDropsSecrets(t *testing.T) {
	var resp struct {
		RemoteAuthentications []remoteAuthenticationRecord `json:"remote_authentications"`
	}
	require.NoError(t, json.Unmarshal([]byte(remoteAuthenticationsJSON), &resp))
	out, err := json.Marshal(resp)
	require.NoError(t, err)
	assert.NotContains(t, string(out), "16egqn")
	assert.NotContains(t, string(out), "SRT2hj")
}

// Synthetic: the documented auth_mode values and an unknown one.
func TestAuthModeName(t *testing.T) {
	for mode, want := range map[int64]string{2: "saml", 3: "jwt", 4: "oidc"} {
		m := mode
		got := remoteAuthenticationRecord{AuthMode: &m}.authModeName()
		require.NotNil(t, got)
		assert.Equal(t, want, *got)
	}
	unknown := int64(7)
	assert.Nil(t, remoteAuthenticationRecord{AuthMode: &unknown}.authModeName())
}

// Synthetic: the accountSettingsJSON fixture.
func TestAccountSettings(t *testing.T) {
	runtime, _ := newTestRuntime(t, map[string]string{"/api/v2/account/settings": accountSettingsJSON})
	s := testRoot(t, runtime).GetSettings()
	require.NoError(t, s.Error)

	assert.True(t, s.Data.ApiTokenAccessEnabled.Data, `"true" as a string reads true`)
	assert.False(t, s.Data.EndUserApiPasswordAccessEnabled.Data)
	assert.True(t, s.Data.ApiAgreementAccepted.Data)
	assert.False(t, s.Data.TeamMemberIdleTimeoutEnabled.Data)
	assert.True(t, s.Data.PrivateAttachmentsEnabled.Data)
	assert.False(t, s.Data.EmailSenderAuthenticationEnabled.Data)
	settings, ok := s.Data.Raw.Data.(map[string]any)
	require.True(t, ok)
	assert.Contains(t, settings, "lotus")
}

// Synthetic: settings without the api section; no target showed this.
func TestAccountSettingsMissingSectionIsNull(t *testing.T) {
	runtime, _ := newTestRuntime(t, map[string]string{"/api/v2/account/settings": `{"settings":{"tickets":{}}}`})
	s := testRoot(t, runtime).GetSettings()
	require.NoError(t, s.Error)
	assert.True(t, s.Data.ApiTokenAccessEnabled.IsNull())
	assert.True(t, s.Data.PrivateAttachmentsEnabled.IsNull())
}

// Synthetic: an account whose security settings endpoint answers 404.
func TestSecuritySettingsReadFailureIsAnError(t *testing.T) {
	runtime, _ := newTestRuntime(t, nil)
	// Unknown paths answer 404 in the fake; a 404 on security settings is an
	// error, never a settings object full of nulls.
	s := testRoot(t, runtime).GetSecurity()
	assert.Error(t, s.Error)
}
