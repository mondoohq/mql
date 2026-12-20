// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"context"
	"encoding/json"
	"strconv"

	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/zendesk/connection"
	"go.mondoo.com/mql/types"
)

// --- security settings ---------------------------------------------------

type securitySettingsRecord struct {
	AdminsCanSetUserPasswords            zBool                  `json:"admins_can_set_user_passwords"`
	AgentSessionTimeout                  *int64                 `json:"agent_session_timeout"`
	EndUserSessionTimeout                *int64                 `json:"end_user_session_timeout"`
	MaximumSessionDuration               *int64                 `json:"maximum_session_duration"`
	MaximumSessionDurationEnabled        zBool                  `json:"maximum_session_duration_enabled"`
	MobileAppAccess                      zBool                  `json:"mobile_app_access"`
	MobileAppSessionTimeout              *int64                 `json:"mobile_app_session_timeout"`
	Assumable                            zBool                  `json:"assumable"`
	AssumptionDuration                   *string                `json:"assumption_duration"`
	AssumptionExpiration                 zTime                  `json:"assumption_expiration"`
	CspBlockingEnabled                   zBool                  `json:"csp_blocking_enabled"`
	EmailAgentWhenSensitiveFieldsChanged zBool                  `json:"email_agent_when_sensitive_fields_changed"`
	TwoFactorLastUpdate                  zTime                  `json:"two_factor_last_update"`
	IP                                   *ipRestrictionRecord   `json:"ip"`
	Authentication                       *authenticationRecords `json:"authentication"`
}

type ipRestrictionRecord struct {
	IPRanges                  zStrings `json:"ip_ranges"`
	IPRestrictionEnabled      zBool    `json:"ip_restriction_enabled"`
	EnableAgentIPRestrictions zBool    `json:"enable_agent_ip_restrictions"`
}

type authenticationRecords struct {
	Agent   *authenticationRecord `json:"agent"`
	EndUser *authenticationRecord `json:"end_user"`
}

type authenticationRecord struct {
	SecurityPolicyID          *int64          `json:"security_policy_id"`
	SecurityPolicyName        *string         `json:"security_policy_name"`
	ZendeskLogin              zBool           `json:"zendesk_login"`
	GoogleLogin               zBool           `json:"google_login"`
	Office365Login            zBool           `json:"office_365_login"`
	FacebookLogin             zBool           `json:"facebook_login"`
	RemoteLogin               zBool           `json:"remote_login"`
	EnforceSso                zBool           `json:"enforce_sso"`
	SsoAutoRedirect           zBool           `json:"sso_auto_redirect"`
	PrimaryExternalAuth       *string         `json:"primary_external_auth"`
	TwoFactorEnforce          zBool           `json:"two_factor_enforce"`
	TwoFactorAllowedMethods   zStrings        `json:"two_factor_allowed_methods"`
	TwoFactorAllowedFrequency *string         `json:"two_factor_allowed_frequency"`
	Office365EnforceTid       zBool           `json:"office_365_enforce_tid"`
	Office365AllowedTids      zStrings        `json:"office_365_allowed_tids"`
	RemoteBypass              *int64          `json:"remote_bypass"`
	RemoteBypassName          *string         `json:"remote_bypass_name"`
	Password                  *passwordRecord `json:"password"`
}

type passwordRecord struct {
	PasswordHistoryLength      *int64 `json:"password_history_length"`
	PasswordLength             *int64 `json:"password_length"`
	PasswordComplexity         *int64 `json:"password_complexity"`
	PasswordInMixedCase        zBool  `json:"password_in_mixed_case"`
	FailedAttemptsAllowed      *int64 `json:"failed_attempts_allowed"`
	MaxSequence                *int64 `json:"max_sequence"`
	DisallowLocalPartFromEmail zBool  `json:"disallow_local_part_from_email"`
	PasswordDuration           *int64 `json:"password_duration"`
}

// remoteBypassName names who may bypass single sign-on. The API sends the
// name next to the number; the number alone maps 1 to owner and 2 to admins.
func (a *authenticationRecord) remoteBypassName() *string {
	if a.RemoteBypassName != nil && *a.RemoteBypassName != "" {
		return a.RemoteBypassName
	}
	if a.RemoteBypass == nil {
		return nil
	}
	var s string
	switch *a.RemoteBypass {
	case 1:
		s = "owner"
	case 2:
		s = "admins"
	default:
		return nil
	}
	return &s
}

// passwordComplexityName names the custom policy's complexity level: 0 none,
// 1 numbers, 2 numbers and special characters. An unknown level is kept as
// its number so a new level still shows.
func passwordComplexityName(level *int64) *string {
	if level == nil {
		return nil
	}
	var s string
	switch *level {
	case 0:
		s = "none"
	case 1:
		s = "numbers"
	case 2:
		s = "numbers_and_special_characters"
	default:
		s = strconv.FormatInt(*level, 10)
	}
	return &s
}

func (r *mqlZendesk) security() (*mqlZendeskSecuritySettings, error) {
	res, err := NewResource(r.MqlRuntime, "zendesk.securitySettings", map[string]*llx.RawData{})
	if err != nil {
		return nil, err
	}
	return res.(*mqlZendeskSecuritySettings), nil
}

func (r *mqlZendeskSecuritySettings) id() (string, error) {
	return "zendesk.securitySettings", nil
}

// initZendeskSecuritySettings reads the security settings, so the resource is
// complete however it is reached.
func initZendeskSecuritySettings(runtime *plugin.Runtime, args map[string]*llx.RawData) (map[string]*llx.RawData, plugin.Resource, error) {
	if len(args) > 0 {
		return args, nil, nil
	}
	var resp struct {
		SecuritySettings securitySettingsRecord `json:"security_settings"`
	}
	if err := zendeskConn(runtime).Get(context.Background(), "/api/v2/security_settings", nil, &resp); err != nil {
		return nil, nil, err
	}
	out, err := securitySettingsArgs(runtime, resp.SecuritySettings)
	return out, nil, err
}

func securitySettingsArgs(runtime *plugin.Runtime, s securitySettingsRecord) (map[string]*llx.RawData, error) {
	ip := s.IP
	if ip == nil {
		ip = &ipRestrictionRecord{}
	}
	auth := s.Authentication
	if auth == nil {
		auth = &authenticationRecords{}
	}
	agent, err := newAuthenticationPolicy(runtime, "teamMember", auth.Agent)
	if err != nil {
		return nil, err
	}
	endUser, err := newAuthenticationPolicy(runtime, "endUser", auth.EndUser)
	if err != nil {
		return nil, err
	}

	return map[string]*llx.RawData{
		"__id":                             llx.StringData("zendesk.securitySettings"),
		"adminsCanSetUserPasswords":        llx.BoolDataPtr(s.AdminsCanSetUserPasswords.Ptr()),
		"teamMemberSessionTimeoutMinutes":  llx.IntDataPtr(s.AgentSessionTimeout),
		"endUserSessionTimeoutMinutes":     llx.IntDataPtr(s.EndUserSessionTimeout),
		"maximumSessionDurationEnabled":    llx.BoolDataPtr(s.MaximumSessionDurationEnabled.Ptr()),
		"maximumSessionDurationMinutes":    llx.IntDataPtr(s.MaximumSessionDuration),
		"mobileAppAccessEnabled":           llx.BoolDataPtr(s.MobileAppAccess.Ptr()),
		"mobileAppSessionTimeoutMinutes":   llx.IntDataPtr(s.MobileAppSessionTimeout),
		"accountAssumptionEnabled":         llx.BoolDataPtr(s.Assumable.Ptr()),
		"assumptionDuration":               llx.StringDataPtr(s.AssumptionDuration),
		"assumptionExpiresAt":              llx.TimeDataPtr(s.AssumptionExpiration.Time()),
		"cspBlockingEnabled":               llx.BoolDataPtr(s.CspBlockingEnabled.Ptr()),
		"sensitiveFieldChangeEmailEnabled": llx.BoolDataPtr(s.EmailAgentWhenSensitiveFieldsChanged.Ptr()),
		"twoFactorUpdatedAt":               llx.TimeDataPtr(s.TwoFactorLastUpdate.Time()),
		"ipRestrictionEnabled":             llx.BoolDataPtr(ip.IPRestrictionEnabled.Ptr()),
		"ipRestrictionTeamMembersOnly":     llx.BoolDataPtr(ip.EnableAgentIPRestrictions.Ptr()),
		"ipRanges":                         llx.ArrayData(strSliceToAny(ip.IPRanges), types.String),
		"teamMemberAuthentication":         agent,
		"endUserAuthentication":            endUser,
	}, nil
}

// newAuthenticationPolicy builds the sign-in policy of one audience. An
// audience the API left out yields a null field rather than a policy whose
// settings all read false.
func newAuthenticationPolicy(runtime *plugin.Runtime, audience string, a *authenticationRecord) (*llx.RawData, error) {
	if a == nil {
		return llx.NilData, nil
	}
	pw := a.Password
	if pw == nil {
		pw = &passwordRecord{}
	}
	res, err := CreateResource(runtime, "zendesk.authenticationPolicy", map[string]*llx.RawData{
		"__id":                             llx.StringData("zendesk.authenticationPolicy/" + audience),
		"audience":                         llx.StringData(audience),
		"passwordSecurityPolicy":           llx.StringDataPtr(a.SecurityPolicyName),
		"passwordSecurityLevel":            llx.IntDataPtr(a.SecurityPolicyID),
		"zendeskLoginAllowed":              llx.BoolDataPtr(a.ZendeskLogin.Ptr()),
		"googleLoginAllowed":               llx.BoolDataPtr(a.GoogleLogin.Ptr()),
		"office365LoginAllowed":            llx.BoolDataPtr(a.Office365Login.Ptr()),
		"facebookLoginAllowed":             llx.BoolDataPtr(a.FacebookLogin.Ptr()),
		"remoteLoginAllowed":               llx.BoolDataPtr(a.RemoteLogin.Ptr()),
		"ssoRequired":                      llx.BoolDataPtr(a.EnforceSso.Ptr()),
		"ssoAutoRedirectEnabled":           llx.BoolDataPtr(a.SsoAutoRedirect.Ptr()),
		"primaryExternalAuth":              llx.StringDataPtr(a.PrimaryExternalAuth),
		"twoFactorRequired":                llx.BoolDataPtr(a.TwoFactorEnforce.Ptr()),
		"twoFactorAllowedMethods":          llx.ArrayData(strSliceToAny(a.TwoFactorAllowedMethods), types.String),
		"twoFactorAllowedFrequency":        llx.StringDataPtr(a.TwoFactorAllowedFrequency),
		"office365TenantRestricted":        llx.BoolDataPtr(a.Office365EnforceTid.Ptr()),
		"office365AllowedTenantIds":        llx.ArrayData(strSliceToAny(a.Office365AllowedTids), types.String),
		"remoteBypass":                     llx.StringDataPtr(a.remoteBypassName()),
		"passwordHistoryLength":            llx.IntDataPtr(pw.PasswordHistoryLength),
		"passwordMinLength":                llx.IntDataPtr(pw.PasswordLength),
		"passwordComplexity":               llx.StringDataPtr(passwordComplexityName(pw.PasswordComplexity)),
		"passwordMixedCaseRequired":        llx.BoolDataPtr(pw.PasswordInMixedCase.Ptr()),
		"failedAttemptsAllowed":            llx.IntDataPtr(pw.FailedAttemptsAllowed),
		"maxSequence":                      llx.IntDataPtr(pw.MaxSequence),
		"passwordEmailLocalPartDisallowed": llx.BoolDataPtr(pw.DisallowLocalPartFromEmail.Ptr()),
		"passwordMaxAgeDays":               llx.IntDataPtr(pw.PasswordDuration),
	})
	if err != nil {
		return nil, err
	}
	return llx.ResourceData(res, "zendesk.authenticationPolicy"), nil
}

func (r *mqlZendeskAuthenticationPolicy) id() (string, error) {
	return "zendesk.authenticationPolicy/" + r.Audience.Data, nil
}

// --- account settings ----------------------------------------------------

// accountSettingsRecord decodes the sections the typed fields read; the whole
// payload is kept for the settings dict.
type accountSettingsRecord struct {
	API *struct {
		APITokenAccess            zBool `json:"api_token_access"`
		APIPasswordAccessEndUsers zBool `json:"api_password_access_end_users"`
		AcceptedAPIAgreement      zBool `json:"accepted_api_agreement"`
	} `json:"api"`
	Agents *struct {
		IdleTimeoutEnabled zBool `json:"idle_timeout_enabled"`
	} `json:"agents"`
	Tickets *struct {
		PrivateAttachments zBool `json:"private_attachments"`
	} `json:"tickets"`
	Email *struct {
		EmailSenderAuthentication zBool `json:"email_sender_authentication"`
	} `json:"email"`
}

func (r *mqlZendesk) settings() (*mqlZendeskAccountSettings, error) {
	res, err := NewResource(r.MqlRuntime, "zendesk.accountSettings", map[string]*llx.RawData{})
	if err != nil {
		return nil, err
	}
	return res.(*mqlZendeskAccountSettings), nil
}

func (r *mqlZendeskAccountSettings) id() (string, error) {
	return "zendesk.accountSettings", nil
}

func initZendeskAccountSettings(runtime *plugin.Runtime, args map[string]*llx.RawData) (map[string]*llx.RawData, plugin.Resource, error) {
	if len(args) > 0 {
		return args, nil, nil
	}
	var resp struct {
		Settings json.RawMessage `json:"settings"`
	}
	if err := zendeskConn(runtime).Get(context.Background(), "/api/v2/account/settings", nil, &resp); err != nil {
		return nil, nil, err
	}
	out, err := accountSettingsArgs(resp.Settings)
	return out, nil, err
}

func accountSettingsArgs(raw json.RawMessage) (map[string]*llx.RawData, error) {
	var s accountSettingsRecord
	var all map[string]any
	if len(raw) > 0 {
		if err := json.Unmarshal(raw, &s); err != nil {
			return nil, llx.MalformedData(err)
		}
		if err := json.Unmarshal(raw, &all); err != nil {
			return nil, llx.MalformedData(err)
		}
	}
	var apiToken, apiPassword, apiAgreement, idle, privAtt, senderAuth *bool
	if s.API != nil {
		apiToken = s.API.APITokenAccess.Ptr()
		apiPassword = s.API.APIPasswordAccessEndUsers.Ptr()
		apiAgreement = s.API.AcceptedAPIAgreement.Ptr()
	}
	if s.Agents != nil {
		idle = s.Agents.IdleTimeoutEnabled.Ptr()
	}
	if s.Tickets != nil {
		privAtt = s.Tickets.PrivateAttachments.Ptr()
	}
	if s.Email != nil {
		senderAuth = s.Email.EmailSenderAuthentication.Ptr()
	}
	settings := llx.NilData
	if all != nil {
		settings = llx.DictData(all)
	}
	return map[string]*llx.RawData{
		"__id":                             llx.StringData("zendesk.accountSettings"),
		"apiTokenAccessEnabled":            llx.BoolDataPtr(apiToken),
		"endUserApiPasswordAccessEnabled":  llx.BoolDataPtr(apiPassword),
		"apiAgreementAccepted":             llx.BoolDataPtr(apiAgreement),
		"teamMemberIdleTimeoutEnabled":     llx.BoolDataPtr(idle),
		"privateAttachmentsEnabled":        llx.BoolDataPtr(privAtt),
		"emailSenderAuthenticationEnabled": llx.BoolDataPtr(senderAuth),
		"raw":                              settings,
	}, nil
}

// --- remote authentications (single sign-on) -----------------------------

// remoteAuthenticationRecord leaves out masked_secret and
// masked_client_secret on purpose: secrets are never read.
type remoteAuthenticationRecord struct {
	ID                            int64    `json:"id"`
	Name                          *string  `json:"name"`
	Label                         *string  `json:"label"`
	AuthMode                      *int64   `json:"auth_mode"`
	AuthModeName                  *string  `json:"auth_mode_name"`
	IsActive                      zBool    `json:"is_active"`
	Agent                         zBool    `json:"agent"`
	EndUser                       zBool    `json:"end_user"`
	AgentPrimary                  zBool    `json:"agent_primary"`
	EndUserPrimary                zBool    `json:"end_user_primary"`
	CanDisplayButtonToTeamMembers zBool    `json:"can_display_button_to_team_members"`
	CanDisplayButtonToEndUsers    zBool    `json:"can_display_button_to_end_users"`
	Priority                      *int64   `json:"priority"`
	RemoteLoginURL                *string  `json:"remote_login_url"`
	RemoteLogoutURL               *string  `json:"remote_logout_url"`
	IPRanges                      zStrings `json:"ip_ranges"`
	Fingerprint                   *string  `json:"fingerprint"`
	UpdateExternalIDs             zBool    `json:"update_external_ids"`
	AuthFlow                      *string  `json:"auth_flow"`
	AutoDiscovery                 zBool    `json:"auto_discovery"`
	IssuerURL                     *string  `json:"issuer_url"`
	AuthURL                       *string  `json:"auth_url"`
	TokenURL                      *string  `json:"token_url"`
	UserInfoURL                   *string  `json:"user_info_url"`
	JwksURL                       *string  `json:"jwks_url"`
	ClientID                      *string  `json:"client_id"`
	Scope                         zStrings `json:"scope"`
}

// authModeName returns saml, jwt or oidc. The API sends the name next to the
// number; the number alone maps 2 to saml, 3 to jwt and 4 to oidc.
func (r remoteAuthenticationRecord) authModeName() *string {
	if r.AuthModeName != nil && *r.AuthModeName != "" {
		return r.AuthModeName
	}
	if r.AuthMode == nil {
		return nil
	}
	var s string
	switch *r.AuthMode {
	case 2:
		s = "saml"
	case 3:
		s = "jwt"
	case 4:
		s = "oidc"
	default:
		return nil
	}
	return &s
}

func (r *mqlZendesk) remoteAuthentications() ([]any, error) {
	// The endpoint documents no pagination; NoCursor still follows a
	// next_page should one ever appear.
	list, err := connection.GetList[remoteAuthenticationRecord](context.Background(), zendeskConn(r.MqlRuntime),
		"/api/v2/remote_authentications", nil, "remote_authentications", connection.ListOptions{NoCursor: true})
	if err != nil {
		return nil, err
	}
	out := make([]any, 0, len(list))
	for _, ra := range list {
		res, err := CreateResource(r.MqlRuntime, "zendesk.remoteAuthentication", map[string]*llx.RawData{
			"__id":                          llx.StringData(idString(ra.ID)),
			"id":                            llx.IntData(ra.ID),
			"name":                          llx.StringDataPtr(ra.Name),
			"label":                         llx.StringDataPtr(ra.Label),
			"authMode":                      llx.StringDataPtr(ra.authModeName()),
			"active":                        llx.BoolDataPtr(ra.IsActive.Ptr()),
			"usedByTeamMembers":             llx.BoolDataPtr(ra.Agent.Ptr()),
			"usedByEndUsers":                llx.BoolDataPtr(ra.EndUser.Ptr()),
			"primaryForTeamMembers":         llx.BoolDataPtr(ra.AgentPrimary.Ptr()),
			"primaryForEndUsers":            llx.BoolDataPtr(ra.EndUserPrimary.Ptr()),
			"canDisplayButtonToTeamMembers": llx.BoolDataPtr(ra.CanDisplayButtonToTeamMembers.Ptr()),
			"canDisplayButtonToEndUsers":    llx.BoolDataPtr(ra.CanDisplayButtonToEndUsers.Ptr()),
			"priority":                      llx.IntDataPtr(ra.Priority),
			"remoteLoginUrl":                llx.StringDataPtr(ra.RemoteLoginURL),
			"remoteLogoutUrl":               llx.StringDataPtr(ra.RemoteLogoutURL),
			"ipRanges":                      llx.ArrayData(strSliceToAny(ra.IPRanges), types.String),
			"fingerprint":                   llx.StringDataPtr(ra.Fingerprint),
			"externalIdUpdateEnabled":       llx.BoolDataPtr(ra.UpdateExternalIDs.Ptr()),
			"authFlow":                      llx.StringDataPtr(ra.AuthFlow),
			"autoDiscoveryEnabled":          llx.BoolDataPtr(ra.AutoDiscovery.Ptr()),
			"issuerUrl":                     llx.StringDataPtr(ra.IssuerURL),
			"authUrl":                       llx.StringDataPtr(ra.AuthURL),
			"tokenUrl":                      llx.StringDataPtr(ra.TokenURL),
			"userInfoUrl":                   llx.StringDataPtr(ra.UserInfoURL),
			"jwksUrl":                       llx.StringDataPtr(ra.JwksURL),
			"clientId":                      llx.StringDataPtr(ra.ClientID),
			"scopes":                        llx.ArrayData(strSliceToAny(ra.Scope), types.String),
		})
		if err != nil {
			return nil, err
		}
		out = append(out, res)
	}
	return out, nil
}

func (r *mqlZendeskRemoteAuthentication) id() (string, error) {
	return idString(r.Id.Data), nil
}
