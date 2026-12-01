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

// decodeConnection decodes a connection as the list endpoint returns it.
func decodeConnection(t *testing.T, data string) *management.ConnectionForList {
	t.Helper()
	var c management.ConnectionForList
	require.NoError(t, json.Unmarshal([]byte(data), &c))
	return &c
}

func connectionOptions(c *management.ConnectionForList) map[string]any {
	if c.Options == nil {
		return nil
	}
	return *c.Options
}

func TestOtpSettings(t *testing.T) {
	// Synthetic: database connection with both channels configured; no target showed this.
	both := decodeConnection(t, `{
		"id": "con_1",
		"strategy": "auth0",
		"options": {
			"otp_settings": {
				"email": {"otp_length": 8, "otp_expiry": 300},
				"phone": {"otp_length": 6, "otp_expiry": 120}
			}
		}
	}`)
	got := connectionDatabaseOptions(both.Strategy, connectionOptions(both)).otp
	require.NotNil(t, got.emailLength)
	require.NotNil(t, got.emailExpiry)
	require.NotNil(t, got.phoneLength)
	require.NotNil(t, got.phoneExpiry)
	assert.Equal(t, int64(8), *got.emailLength)
	assert.Equal(t, int64(300), *got.emailExpiry)
	assert.Equal(t, int64(6), *got.phoneLength)
	assert.Equal(t, int64(120), *got.phoneExpiry)

	// Synthetic: only the email expiry configured; everything else stays null, not zero.
	emailOnly := decodeConnection(t, `{
		"id": "con_2",
		"strategy": "auth0",
		"options": {"otp_settings": {"email": {"otp_expiry": 600}}}
	}`)
	got = connectionDatabaseOptions(emailOnly.Strategy, connectionOptions(emailOnly)).otp
	assert.Nil(t, got.emailLength)
	require.NotNil(t, got.emailExpiry)
	assert.Equal(t, int64(600), *got.emailExpiry)
	assert.Nil(t, got.phoneLength)
	assert.Nil(t, got.phoneExpiry)

	// Synthetic: feature not enabled, so the API omits otp_settings.
	absent := decodeConnection(t, `{"id": "con_3", "strategy": "auth0", "options": {}}`)
	assert.Equal(t, otpChannelSettings{}, connectionDatabaseOptions(absent.Strategy, connectionOptions(absent)).otp)
}

func TestConnectionDatabaseOptions(t *testing.T) {
	// Synthetic: database connection with the password and MFA settings Auth0 returns; no target showed this.
	db := decodeConnection(t, `{
		"id": "con_1",
		"strategy": "auth0",
		"options": {
			"passwordPolicy": "good",
			"disable_signup": true,
			"requires_username": false,
			"brute_force_protection": true,
			"password_dictionary": {"enable": true, "dictionary": []},
			"password_history": {"enable": true, "size": 5},
			"password_no_personal_info": {"enable": false},
			"mfa": {"active": true, "return_enroll_settings": false}
		}
	}`)
	got := connectionDatabaseOptions(db.Strategy, connectionOptions(db))
	require.NotNil(t, got.passwordPolicy)
	assert.Equal(t, "good", *got.passwordPolicy)
	require.NotNil(t, got.disableSignup)
	assert.True(t, *got.disableSignup)
	require.NotNil(t, got.requiresUsername)
	assert.False(t, *got.requiresUsername)
	require.NotNil(t, got.bruteForceProtection)
	assert.True(t, *got.bruteForceProtection)
	require.NotNil(t, got.passwordDictionaryEnabled)
	assert.True(t, *got.passwordDictionaryEnabled)
	require.NotNil(t, got.passwordHistoryEnabled)
	assert.True(t, *got.passwordHistoryEnabled)
	require.NotNil(t, got.passwordHistorySize)
	assert.Equal(t, int64(5), *got.passwordHistorySize)
	require.NotNil(t, got.noPersonalInfo)
	assert.False(t, *got.noPersonalInfo)
	require.NotNil(t, got.mfaActive)
	assert.True(t, *got.mfaActive)
	require.NotNil(t, got.mfaReturnEnrollSettings)
	assert.False(t, *got.mfaReturnEnrollSettings)

	// Synthetic: a passwordless connection also has disable_signup, but the
	// typed fields describe database connections only and stay null.
	email := decodeConnection(t, `{
		"id": "con_2",
		"strategy": "email",
		"options": {"disable_signup": true, "brute_force_protection": true}
	}`)
	assert.Equal(t, databaseOptions{}, connectionDatabaseOptions(email.Strategy, connectionOptions(email)))

	// Synthetic: a database connection without options.
	assert.Equal(t, databaseOptions{}, connectionDatabaseOptions(db.Strategy, nil))
}
