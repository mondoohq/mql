// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"encoding/json"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Synthetic: shaped after AuthConfigResponse_Output in the Management API's
// OpenAPI document; no live project backed this test.
const authConfigPayload = `{
	"disable_signup": false,
	"external_anonymous_users_enabled": true,
	"external_email_enabled": true,
	"external_phone_enabled": false,
	"external_github_enabled": true,
	"external_github_secret": "SHOULD_NOT_BE_READ",
	"external_google_enabled": null,
	"external_web3_solana_enabled": true,
	"external_apple_enabled": false,
	"mailer_autoconfirm": true,
	"mailer_allow_unverified_email_sign_ins": false,
	"mailer_secure_email_change_enabled": true,
	"mailer_otp_exp": 3600,
	"mailer_otp_length": 6,
	"password_min_length": 6,
	"password_required_characters": "",
	"password_hibp_enabled": false,
	"mfa_totp_enroll_enabled": true,
	"mfa_totp_verify_enabled": true,
	"mfa_phone_enroll_enabled": false,
	"mfa_phone_verify_enabled": false,
	"mfa_web_authn_enroll_enabled": null,
	"mfa_max_enrolled_factors": 10,
	"jwt_exp": 3600,
	"refresh_token_rotation_enabled": true,
	"security_refresh_token_reuse_interval": 10,
	"security_captcha_enabled": false,
	"security_captcha_provider": null,
	"security_captcha_secret": "SHOULD_NOT_BE_READ",
	"smtp_pass": "SHOULD_NOT_BE_READ",
	"site_url": "http://localhost:3000",
	"uri_allow_list": "https://app.example.com/**,http://localhost:3000",
	"rate_limit_email_sent": 2
}`

func TestAuthConfigDecodes(t *testing.T) {
	var rec authConfigRecord
	require.NoError(t, json.Unmarshal([]byte(authConfigPayload), &rec))

	require.NotNil(t, rec.DisableSignup)
	assert.False(t, *rec.DisableSignup)
	require.NotNil(t, rec.MailerAutoconfirm)
	assert.True(t, *rec.MailerAutoconfirm)
	require.NotNil(t, rec.PasswordHibpEnabled)
	assert.False(t, *rec.PasswordHibpEnabled)
	require.NotNil(t, rec.PasswordMinLength)
	assert.Equal(t, int64(6), *rec.PasswordMinLength)
	require.NotNil(t, rec.ExternalAnonymousUsersEnabled)
	assert.True(t, *rec.ExternalAnonymousUsersEnabled)
	require.NotNil(t, rec.MfaTotpEnrollEnabled)
	assert.True(t, *rec.MfaTotpEnrollEnabled)
	require.NotNil(t, rec.MfaPhoneVerifyEnabled)
	assert.False(t, *rec.MfaPhoneVerifyEnabled)
	require.NotNil(t, rec.RateLimitEmailSent)
	assert.Equal(t, int64(2), *rec.RateLimitEmailSent)

	// Null and absent settings stay unset rather than reading as false or 0.
	assert.Nil(t, rec.MfaWebAuthnEnrollEnabled)
	assert.Nil(t, rec.SecurityCaptchaProvider)
	assert.Nil(t, rec.SamlEnabled)
	assert.Nil(t, rec.RateLimitOtp)

	out, err := json.Marshal(rec)
	require.NoError(t, err)
	assert.NotContains(t, string(out), "SHOULD_NOT_BE_READ")
}

func TestEnabledExternalProviders(t *testing.T) {
	got, err := enabledExternalProviders([]byte(authConfigPayload))
	require.NoError(t, err)
	// email, phone and anonymous users have their own fields; null and false
	// providers are off; external_github_secret is not an _enabled setting.
	assert.Equal(t, []string{"github", "web3_solana"}, got)

	got, err = enabledExternalProviders([]byte(`{}`))
	require.NoError(t, err)
	assert.Empty(t, got)

	_, err = enabledExternalProviders([]byte(`[`))
	assert.Error(t, err)
}

// Synthetic: shaped after the OpenAPI schemas of the settings endpoints; no
// live project backed these tests.

func TestSslEnforcementDecodes(t *testing.T) {
	var rec sslEnforcementRecord
	require.NoError(t, json.Unmarshal([]byte(`{"currentConfig":{"database":true},"appliedSuccessfully":true}`), &rec))
	assert.True(t, rec.CurrentConfig.Database)

	assert.True(t, rec.AppliedSuccessfully)
	assert.True(t, rec.enforced())

	rec = sslEnforcementRecord{}
	require.NoError(t, json.Unmarshal([]byte(`{"currentConfig":{"database":false},"appliedSuccessfully":true}`), &rec))
	assert.False(t, rec.CurrentConfig.Database)
	assert.False(t, rec.enforced())

	// Synthetic: SSL requested but the change did not apply; no live project
	// showed this. The Supabase CLI reports such a project as not enforcing SSL.
	rec = sslEnforcementRecord{}
	require.NoError(t, json.Unmarshal([]byte(`{"currentConfig":{"database":true},"appliedSuccessfully":false}`), &rec))
	assert.True(t, rec.CurrentConfig.Database)
	assert.False(t, rec.enforced())
}

func TestNetworkRestrictionsDecodeAndReachability(t *testing.T) {
	const payload = `{
		"entitlement": "allowed",
		"config": {"dbAllowedCidrs": ["203.0.113.0/24"], "dbAllowedCidrsV6": ["2001:db8::/32"]},
		"status": "applied",
		"updated_at": "2026-01-02T03:04:05Z",
		"applied_at": "2026-01-02T03:04:06Z"
	}`
	var rec networkRestrictionsRecord
	require.NoError(t, json.Unmarshal([]byte(payload), &rec))
	assert.Equal(t, "allowed", rec.Entitlement)
	assert.Equal(t, "applied", rec.Status)
	assert.Equal(t, []string{"203.0.113.0/24"}, rec.Config.DBAllowedCidrs)
	assert.Equal(t, []string{"203.0.113.0/24", "2001:db8::/32"}, rec.Config.restrictions())
	assert.Equal(t, []string{"2001:db8::/32"}, rec.Config.DBAllowedCidrsV6)
	assert.NotNil(t, rec.AppliedAt.Time())
	assert.False(t, rec.Config.internetReachable())

	cases := []struct {
		name string
		v4   []string
		v6   []string
		want bool
	}{
		// Supabase documents an empty list as "no restrictions applied".
		{"never restricted", nil, nil, true},
		{"explicitly open v4", []string{"0.0.0.0/0"}, nil, true},
		{"explicitly open v6", []string{"203.0.113.0/24"}, []string{"::/0"}, true},
		{"split /1 halves", []string{"0.0.0.0/1", "128.0.0.0/1"}, nil, true},
		{"private only", []string{"10.0.0.0/8"}, nil, false},
		{"single office", []string{"198.51.100.7/32"}, []string{}, false},
	}
	for _, tc := range cases {
		cfg := networkRestrictionsConfig{DBAllowedCidrs: tc.v4, DBAllowedCidrsV6: tc.v6}
		assert.Equal(t, tc.want, cfg.internetReachable(), tc.name)
	}
}

func TestPostgrestRecordDropsJwtSecret(t *testing.T) {
	const payload = `{"db_schema":"public, graphql_public","max_rows":1000,"db_extra_search_path":"public,extensions","db_pool":null,"db_pool_acquisition_timeout":null,"db_pool_max_lifetime":null,"db_pool_max_idletime":null,"jwt_secret":"SHOULD_NOT_BE_READ"}`
	var rec postgrestRecord
	require.NoError(t, json.Unmarshal([]byte(payload), &rec))
	assert.Equal(t, []string{"public", "graphql_public"}, splitList(rec.DBSchema))
	assert.Equal(t, []string{"public", "extensions"}, splitList(rec.DBExtraSearchPath))
	assert.Equal(t, int64(1000), rec.MaxRows)

	out, err := json.Marshal(rec)
	require.NoError(t, err)
	assert.NotContains(t, string(out), "SHOULD_NOT_BE_READ")
}

func TestPostgresConfigDecodes(t *testing.T) {
	var rec postgresConfigRecord
	require.NoError(t, json.Unmarshal([]byte(`{"log_connections":false,"statement_timeout":"8s","session_replication_role":"origin","max_connections":60}`), &rec))
	require.NotNil(t, rec.LogConnections)
	assert.False(t, *rec.LogConnections)
	assert.Nil(t, rec.LogDisconnections)
	assert.Equal(t, "8s", *rec.StatementTimeout)
	assert.Equal(t, "origin", *rec.SessionReplicationRole)
	assert.Equal(t, int64(60), *rec.MaxConnections)
}

func TestPoolerRecordDropsConnectionStrings(t *testing.T) {
	const payload = `[{"identifier":"abcdefghijklmnopqrst","database_type":"PRIMARY","is_using_scram_auth":true,"db_user":"postgres","db_host":"aws-0-us-east-1.pooler.supabase.com","db_port":6543,"db_name":"postgres","connection_string":"postgresql://SHOULD_NOT_BE_READ","connectionString":"postgresql://SHOULD_NOT_BE_READ","default_pool_size":15,"max_client_conn":200,"pool_mode":"transaction"}]`
	var recs []poolerRecord
	require.NoError(t, json.Unmarshal([]byte(payload), &recs))
	require.Len(t, recs, 1)
	assert.Equal(t, "transaction", recs[0].PoolMode)
	assert.Equal(t, int64(6543), recs[0].DBPort)
	assert.Equal(t, int64(15), *recs[0].DefaultPoolSize)
	assert.True(t, recs[0].IsUsingScramAuth)
	out, err := json.Marshal(recs)
	require.NoError(t, err)
	assert.NotContains(t, string(out), "SHOULD_NOT_BE_READ")
}

func TestStorageConfigDecodes(t *testing.T) {
	var rec storageConfigRecord
	require.NoError(t, json.Unmarshal([]byte(`{"fileSizeLimit":52428800,"features":{"imageTransformation":{"enabled":true},"s3Protocol":{"enabled":false}},"migrationVersion":"x"}`), &rec))
	assert.Equal(t, int64(52428800), *rec.FileSizeLimit)
	assert.Equal(t, map[string]any{"enabled": false}, rec.Features["s3Protocol"])
}
