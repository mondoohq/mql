// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"context"
	"encoding/json"
	"slices"
	"strings"

	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers/supabase/connection"
	"go.mondoo.com/mql/types"
	"go.mondoo.com/mql/utils/netx"
)

// The settings sections follow the project settings of the Supabase Terraform
// provider: api (PostgREST configuration), auth, database (Postgres
// configuration), network (network restrictions), pooler, storage, and
// ssl_enforcement. Each section reads the same Management API endpoint the
// Terraform provider reads, and each field keeps the endpoint's key name in
// camel case.

// mqlSupabaseProjectSettingsInternal keeps the project the settings belong to.
type mqlSupabaseProjectSettingsInternal struct {
	cacheProjectRef string
}

func (p *mqlSupabaseProject) settings() (*mqlSupabaseProjectSettings, error) {
	res, err := CreateResource(p.MqlRuntime, "supabase.projectSettings", map[string]*llx.RawData{
		"__id": llx.StringData(p.Ref.Data + "/settings"),
	})
	if err != nil {
		return nil, err
	}
	settings := res.(*mqlSupabaseProjectSettings)
	settings.cacheProjectRef = p.Ref.Data
	return settings, nil
}

// --- ssl_enforcement ------------------------------------------------------

// sslEnforcementRecord is the body of GET /v1/projects/{ref}/ssl-enforcement.
type sslEnforcementRecord struct {
	CurrentConfig struct {
		Database bool `json:"database"`
	} `json:"currentConfig"`
	AppliedSuccessfully bool `json:"appliedSuccessfully"`
}

// enforced reports whether the database requires SSL. A configuration that
// asks for SSL but was not applied successfully does not enforce it, which is
// how the Supabase CLI reads the same response.
func (r sslEnforcementRecord) enforced() bool {
	return r.CurrentConfig.Database && r.AppliedSuccessfully
}

func (s *mqlSupabaseProjectSettings) sslEnforcement() (bool, error) {
	c := supabaseConn(s.MqlRuntime)
	var rec sslEnforcementRecord
	if err := c.Get(context.Background(), projectPath(s.cacheProjectRef, "/ssl-enforcement"), nil, &rec); err != nil {
		return false, connection.Classify(err)
	}
	return rec.enforced(), nil
}

// --- network --------------------------------------------------------------

// networkRestrictionsRecord is the body of
// GET /v1/projects/{ref}/network-restrictions.
type networkRestrictionsRecord struct {
	Entitlement string                    `json:"entitlement"`
	Config      networkRestrictionsConfig `json:"config"`
	Status      string                    `json:"status"`
	UpdatedAt   apiTime                   `json:"updated_at"`
	AppliedAt   apiTime                   `json:"applied_at"`
}

type networkRestrictionsConfig struct {
	DBAllowedCidrs   []string `json:"dbAllowedCidrs"`
	DBAllowedCidrsV6 []string `json:"dbAllowedCidrsV6"`
}

// restrictions returns the IPv4 and IPv6 ranges as one list, the shape the
// Terraform provider's network settings use.
func (n networkRestrictionsConfig) restrictions() []string {
	return append(append([]string{}, n.DBAllowedCidrs...), n.DBAllowedCidrsV6...)
}

// internetReachable reports whether the allowed ranges let the internet
// connect. No range in either family means no restriction was ever applied,
// which lets every address connect.
func (n networkRestrictionsConfig) internetReachable() bool {
	all := n.restrictions()
	if len(all) == 0 {
		return true
	}
	return netx.CoversInternet(all...)
}

func (s *mqlSupabaseProjectSettings) network() (*mqlSupabaseNetworkSettings, error) {
	c := supabaseConn(s.MqlRuntime)
	var rec networkRestrictionsRecord
	if err := c.Get(context.Background(), projectPath(s.cacheProjectRef, "/network-restrictions"), nil, &rec); err != nil {
		return nil, connection.Classify(err)
	}

	res, err := CreateResource(s.MqlRuntime, "supabase.networkSettings", map[string]*llx.RawData{
		"__id":              llx.StringData(s.cacheProjectRef + "/settings/network"),
		"restrictions":      llx.ArrayData(strSliceToAny(rec.Config.restrictions()), types.String),
		"dbAllowedCidrs":    llx.ArrayData(strSliceToAny(rec.Config.DBAllowedCidrs), types.String),
		"dbAllowedCidrsV6":  llx.ArrayData(strSliceToAny(rec.Config.DBAllowedCidrsV6), types.String),
		"entitlement":       llx.StringData(rec.Entitlement),
		"status":            llx.StringData(rec.Status),
		"updatedAt":         llx.TimeDataPtr(rec.UpdatedAt.Time()),
		"appliedAt":         llx.TimeDataPtr(rec.AppliedAt.Time()),
		"internetReachable": llx.BoolData(rec.Config.internetReachable()),
	})
	if err != nil {
		return nil, err
	}
	return res.(*mqlSupabaseNetworkSettings), nil
}

// --- api ------------------------------------------------------------------

// postgrestRecord is the subset of GET /v1/projects/{ref}/postgrest the
// provider reads. The response also carries the project's JWT secret, which
// is deliberately not decoded.
type postgrestRecord struct {
	DBSchema          string `json:"db_schema"`
	MaxRows           int64  `json:"max_rows"`
	DBExtraSearchPath string `json:"db_extra_search_path"`
}

func (s *mqlSupabaseProjectSettings) api() (*mqlSupabaseApiSettings, error) {
	c := supabaseConn(s.MqlRuntime)
	var rec postgrestRecord
	if err := c.Get(context.Background(), projectPath(s.cacheProjectRef, "/postgrest"), nil, &rec); err != nil {
		return nil, connection.Classify(err)
	}

	res, err := CreateResource(s.MqlRuntime, "supabase.apiSettings", map[string]*llx.RawData{
		"__id":              llx.StringData(s.cacheProjectRef + "/settings/api"),
		"dbSchema":          llx.ArrayData(strSliceToAny(splitList(rec.DBSchema)), types.String),
		"dbExtraSearchPath": llx.ArrayData(strSliceToAny(splitList(rec.DBExtraSearchPath)), types.String),
		"maxRows":           llx.IntData(rec.MaxRows),
	})
	if err != nil {
		return nil, err
	}
	return res.(*mqlSupabaseApiSettings), nil
}

// --- database -------------------------------------------------------------

// postgresConfigRecord is the subset of
// GET /v1/projects/{ref}/config/database/postgres the provider reads. A
// parameter the project has not set is absent.
type postgresConfigRecord struct {
	LogConnections         *bool   `json:"log_connections"`
	LogDisconnections      *bool   `json:"log_disconnections"`
	LogLockWaits           *bool   `json:"log_lock_waits"`
	StatementTimeout       *string `json:"statement_timeout"`
	SessionReplicationRole *string `json:"session_replication_role"`
	MaxConnections         *int64  `json:"max_connections"`
}

func (s *mqlSupabaseProjectSettings) database() (*mqlSupabaseDatabaseSettings, error) {
	c := supabaseConn(s.MqlRuntime)
	var rec postgresConfigRecord
	if err := c.Get(context.Background(), projectPath(s.cacheProjectRef, "/config/database/postgres"), nil, &rec); err != nil {
		return nil, connection.Classify(err)
	}

	res, err := CreateResource(s.MqlRuntime, "supabase.databaseSettings", map[string]*llx.RawData{
		"__id":                   llx.StringData(s.cacheProjectRef + "/settings/database"),
		"logConnections":         llx.BoolDataPtr(rec.LogConnections),
		"logDisconnections":      llx.BoolDataPtr(rec.LogDisconnections),
		"logLockWaits":           llx.BoolDataPtr(rec.LogLockWaits),
		"statementTimeout":       llx.StringDataPtr(rec.StatementTimeout),
		"sessionReplicationRole": llx.StringDataPtr(rec.SessionReplicationRole),
		"maxConnections":         llx.IntDataPtr(rec.MaxConnections),
	})
	if err != nil {
		return nil, err
	}
	return res.(*mqlSupabaseDatabaseSettings), nil
}

// --- pooler ---------------------------------------------------------------

// poolerRecord is an entry of GET /v1/projects/{ref}/config/database/pooler.
// The entry also carries connection strings, which are not decoded.
type poolerRecord struct {
	Identifier       string `json:"identifier"`
	DatabaseType     string `json:"database_type"`
	PoolMode         string `json:"pool_mode"`
	DefaultPoolSize  *int64 `json:"default_pool_size"`
	MaxClientConn    *int64 `json:"max_client_conn"`
	IsUsingScramAuth bool   `json:"is_using_scram_auth"`
	DBHost           string `json:"db_host"`
	DBPort           int64  `json:"db_port"`
}

func (s *mqlSupabaseProjectSettings) poolers() ([]any, error) {
	c := supabaseConn(s.MqlRuntime)
	var records []poolerRecord
	if err := c.Get(context.Background(), projectPath(s.cacheProjectRef, "/config/database/pooler"), nil, &records); err != nil {
		return nil, connection.Classify(err)
	}

	res := []any{}
	for i, rec := range records {
		key := rec.Identifier
		if key == "" {
			key = itoa(int64(i))
		}
		obj, err := CreateResource(s.MqlRuntime, "supabase.poolerSettings", map[string]*llx.RawData{
			"__id":             llx.StringData(s.cacheProjectRef + "/settings/pooler/" + key + "/" + rec.PoolMode),
			"identifier":       llx.StringData(rec.Identifier),
			"databaseType":     llx.StringData(rec.DatabaseType),
			"poolMode":         llx.StringData(rec.PoolMode),
			"defaultPoolSize":  llx.IntDataPtr(rec.DefaultPoolSize),
			"maxClientConn":    llx.IntDataPtr(rec.MaxClientConn),
			"isUsingScramAuth": llx.BoolData(rec.IsUsingScramAuth),
			"dbHost":           llx.StringData(rec.DBHost),
			"dbPort":           llx.IntData(rec.DBPort),
		})
		if err != nil {
			return nil, err
		}
		res = append(res, obj)
	}
	return res, nil
}

// --- storage --------------------------------------------------------------

// storageConfigRecord is the subset of GET /v1/projects/{ref}/config/storage
// the provider reads.
type storageConfigRecord struct {
	FileSizeLimit *int64         `json:"fileSizeLimit"`
	Features      map[string]any `json:"features"`
}

func (s *mqlSupabaseProjectSettings) storage() (*mqlSupabaseStorageSettings, error) {
	c := supabaseConn(s.MqlRuntime)
	var rec storageConfigRecord
	if err := c.Get(context.Background(), projectPath(s.cacheProjectRef, "/config/storage"), nil, &rec); err != nil {
		return nil, connection.Classify(err)
	}

	var features any
	if rec.Features != nil {
		features = rec.Features
	}
	res, err := CreateResource(s.MqlRuntime, "supabase.storageSettings", map[string]*llx.RawData{
		"__id":          llx.StringData(s.cacheProjectRef + "/settings/storage"),
		"fileSizeLimit": llx.IntDataPtr(rec.FileSizeLimit),
		"features":      llx.DictData(features),
	})
	if err != nil {
		return nil, err
	}
	return res.(*mqlSupabaseStorageSettings), nil
}

// --- auth -----------------------------------------------------------------

// authConfigRecord is the subset of GET /v1/projects/{ref}/config/auth the
// provider reads. The response also carries secrets (SMTP password, provider
// client secrets, CAPTCHA secret, hook secrets); none of them is a field here,
// so none is decoded. Every setting is nullable in the API.
type authConfigRecord struct {
	DisableSignup                                 *bool   `json:"disable_signup"`
	ExternalAnonymousUsersEnabled                 *bool   `json:"external_anonymous_users_enabled"`
	ExternalEmailEnabled                          *bool   `json:"external_email_enabled"`
	ExternalPhoneEnabled                          *bool   `json:"external_phone_enabled"`
	MailerAutoconfirm                             *bool   `json:"mailer_autoconfirm"`
	MailerAllowUnverifiedEmailSignIns             *bool   `json:"mailer_allow_unverified_email_sign_ins"`
	MailerSecureEmailChangeEnabled                *bool   `json:"mailer_secure_email_change_enabled"`
	MailerOtpExp                                  *int64  `json:"mailer_otp_exp"`
	MailerOtpLength                               *int64  `json:"mailer_otp_length"`
	PasswordMinLength                             *int64  `json:"password_min_length"`
	PasswordRequiredCharacters                    *string `json:"password_required_characters"`
	PasswordHibpEnabled                           *bool   `json:"password_hibp_enabled"`
	MfaTotpEnrollEnabled                          *bool   `json:"mfa_totp_enroll_enabled"`
	MfaTotpVerifyEnabled                          *bool   `json:"mfa_totp_verify_enabled"`
	MfaPhoneEnrollEnabled                         *bool   `json:"mfa_phone_enroll_enabled"`
	MfaPhoneVerifyEnabled                         *bool   `json:"mfa_phone_verify_enabled"`
	MfaWebAuthnEnrollEnabled                      *bool   `json:"mfa_web_authn_enroll_enabled"`
	MfaWebAuthnVerifyEnabled                      *bool   `json:"mfa_web_authn_verify_enabled"`
	MfaMaxEnrolledFactors                         *int64  `json:"mfa_max_enrolled_factors"`
	JwtExp                                        *int64  `json:"jwt_exp"`
	RefreshTokenRotationEnabled                   *bool   `json:"refresh_token_rotation_enabled"`
	SecurityRefreshTokenReuseInterval             *int64  `json:"security_refresh_token_reuse_interval"`
	SecurityCaptchaEnabled                        *bool   `json:"security_captcha_enabled"`
	SecurityCaptchaProvider                       *string `json:"security_captcha_provider"`
	SecurityManualLinkingEnabled                  *bool   `json:"security_manual_linking_enabled"`
	SecurityUpdatePasswordRequireReauthentication *bool   `json:"security_update_password_require_reauthentication"`
	SecurityUpdatePasswordRequireCurrentPassword  *bool   `json:"security_update_password_require_current_password"`
	SamlEnabled                                   *bool   `json:"saml_enabled"`
	SiteURL                                       *string `json:"site_url"`
	URIAllowList                                  *string `json:"uri_allow_list"`
	RateLimitEmailSent                            *int64  `json:"rate_limit_email_sent"`
	RateLimitOtp                                  *int64  `json:"rate_limit_otp"`
	RateLimitVerify                               *int64  `json:"rate_limit_verify"`
	RateLimitTokenRefresh                         *int64  `json:"rate_limit_token_refresh"`
	RateLimitAnonymousUsers                       *int64  `json:"rate_limit_anonymous_users"`
}

// nonSocialProviders are external_*_enabled settings that are not third-party
// identity providers and have their own fields.
var nonSocialProviders = []string{"email", "phone", "anonymous_users"}

// enabledExternalProviders returns the third-party sign-in providers switched
// on in an auth config body, read from its external_<provider>_enabled
// settings. Only those boolean settings are decoded.
func enabledExternalProviders(body []byte) ([]string, error) {
	var raw map[string]json.RawMessage
	if err := json.Unmarshal(body, &raw); err != nil {
		return nil, err
	}
	out := []string{}
	for key, value := range raw {
		name, ok := strings.CutPrefix(key, "external_")
		if !ok {
			continue
		}
		name, ok = strings.CutSuffix(name, "_enabled")
		if !ok || name == "" || slices.Contains(nonSocialProviders, name) {
			continue
		}
		var enabled *bool
		if err := json.Unmarshal(value, &enabled); err != nil || enabled == nil || !*enabled {
			continue
		}
		out = append(out, name)
	}
	slices.Sort(out)
	return out, nil
}

func (s *mqlSupabaseProjectSettings) auth() (*mqlSupabaseAuthSettings, error) {
	c := supabaseConn(s.MqlRuntime)
	var body json.RawMessage
	if err := c.Get(context.Background(), projectPath(s.cacheProjectRef, "/config/auth"), nil, &body); err != nil {
		return nil, connection.Classify(err)
	}

	var rec authConfigRecord
	if err := json.Unmarshal(body, &rec); err != nil {
		return nil, llx.MalformedData(err)
	}
	providers, err := enabledExternalProviders(body)
	if err != nil {
		return nil, llx.MalformedData(err)
	}

	uriAllowList := []string{}
	if rec.URIAllowList != nil {
		uriAllowList = splitList(*rec.URIAllowList)
	}

	res, err := CreateResource(s.MqlRuntime, "supabase.authSettings", map[string]*llx.RawData{
		"__id":                                          llx.StringData(s.cacheProjectRef + "/settings/auth"),
		"disableSignup":                                 llx.BoolDataPtr(rec.DisableSignup),
		"externalAnonymousUsersEnabled":                 llx.BoolDataPtr(rec.ExternalAnonymousUsersEnabled),
		"externalEmailEnabled":                          llx.BoolDataPtr(rec.ExternalEmailEnabled),
		"externalPhoneEnabled":                          llx.BoolDataPtr(rec.ExternalPhoneEnabled),
		"mailerAutoconfirm":                             llx.BoolDataPtr(rec.MailerAutoconfirm),
		"mailerAllowUnverifiedEmailSignIns":             llx.BoolDataPtr(rec.MailerAllowUnverifiedEmailSignIns),
		"mailerSecureEmailChangeEnabled":                llx.BoolDataPtr(rec.MailerSecureEmailChangeEnabled),
		"mailerOtpExp":                                  llx.IntDataPtr(rec.MailerOtpExp),
		"mailerOtpLength":                               llx.IntDataPtr(rec.MailerOtpLength),
		"passwordMinLength":                             llx.IntDataPtr(rec.PasswordMinLength),
		"passwordRequiredCharacters":                    llx.StringDataPtr(rec.PasswordRequiredCharacters),
		"passwordHibpEnabled":                           llx.BoolDataPtr(rec.PasswordHibpEnabled),
		"mfaTotpEnrollEnabled":                          llx.BoolDataPtr(rec.MfaTotpEnrollEnabled),
		"mfaTotpVerifyEnabled":                          llx.BoolDataPtr(rec.MfaTotpVerifyEnabled),
		"mfaPhoneEnrollEnabled":                         llx.BoolDataPtr(rec.MfaPhoneEnrollEnabled),
		"mfaPhoneVerifyEnabled":                         llx.BoolDataPtr(rec.MfaPhoneVerifyEnabled),
		"mfaWebAuthnEnrollEnabled":                      llx.BoolDataPtr(rec.MfaWebAuthnEnrollEnabled),
		"mfaWebAuthnVerifyEnabled":                      llx.BoolDataPtr(rec.MfaWebAuthnVerifyEnabled),
		"mfaMaxEnrolledFactors":                         llx.IntDataPtr(rec.MfaMaxEnrolledFactors),
		"jwtExp":                                        llx.IntDataPtr(rec.JwtExp),
		"refreshTokenRotationEnabled":                   llx.BoolDataPtr(rec.RefreshTokenRotationEnabled),
		"securityRefreshTokenReuseInterval":             llx.IntDataPtr(rec.SecurityRefreshTokenReuseInterval),
		"securityCaptchaEnabled":                        llx.BoolDataPtr(rec.SecurityCaptchaEnabled),
		"securityCaptchaProvider":                       llx.StringDataPtr(rec.SecurityCaptchaProvider),
		"securityManualLinkingEnabled":                  llx.BoolDataPtr(rec.SecurityManualLinkingEnabled),
		"securityUpdatePasswordRequireReauthentication": llx.BoolDataPtr(rec.SecurityUpdatePasswordRequireReauthentication),
		"securityUpdatePasswordRequireCurrentPassword":  llx.BoolDataPtr(rec.SecurityUpdatePasswordRequireCurrentPassword),
		"samlEnabled":                                   llx.BoolDataPtr(rec.SamlEnabled),
		"siteUrl":                                       llx.StringDataPtr(rec.SiteURL),
		"uriAllowList":                                  llx.ArrayData(strSliceToAny(uriAllowList), types.String),
		"externalProvidersEnabled":                      llx.ArrayData(strSliceToAny(providers), types.String),
		"rateLimitEmailSent":                            llx.IntDataPtr(rec.RateLimitEmailSent),
		"rateLimitOtp":                                  llx.IntDataPtr(rec.RateLimitOtp),
		"rateLimitVerify":                               llx.IntDataPtr(rec.RateLimitVerify),
		"rateLimitTokenRefresh":                         llx.IntDataPtr(rec.RateLimitTokenRefresh),
		"rateLimitAnonymousUsers":                       llx.IntDataPtr(rec.RateLimitAnonymousUsers),
	})
	if err != nil {
		return nil, err
	}
	return res.(*mqlSupabaseAuthSettings), nil
}
