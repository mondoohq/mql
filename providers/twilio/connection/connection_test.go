// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package connection

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/providers-sdk/v1/inventory"
	"go.mondoo.com/mql/providers-sdk/v1/vault"
)

func clearTwilioEnv(t *testing.T) {
	for _, k := range []string{"TWILIO_ACCOUNT_SID", "TWILIO_AUTH_TOKEN", "TWILIO_API_KEY", "TWILIO_API_SECRET"} {
		t.Setenv(k, "")
	}
}

// Synthetic: credentials passed as flags; no target needed.
func TestNewConnectionWithAuthToken(t *testing.T) {
	clearTwilioEnv(t)
	conf := &inventory.Config{
		Options:     map[string]string{OptionAccountSid: "AC123"},
		Credentials: []*vault.Credential{vault.NewPasswordCredential("", "token")},
	}
	conn, err := NewTwilioConnection(1, &inventory.Asset{}, conf)
	require.NoError(t, err)
	assert.Equal(t, "AC123", conn.username)
	assert.Equal(t, "token", conn.password)
	assert.Equal(t, "AC123", conn.AccountSid())
}

// Synthetic: an API key SID with its secret as the password credential.
func TestNewConnectionWithAPIKey(t *testing.T) {
	clearTwilioEnv(t)
	conf := &inventory.Config{
		Options:     map[string]string{OptionAccountSid: "AC123", OptionAPIKey: "SK456"},
		Credentials: []*vault.Credential{vault.NewPasswordCredential("", "keysecret")},
	}
	conn, err := NewTwilioConnection(1, &inventory.Asset{}, conf)
	require.NoError(t, err)
	assert.Equal(t, "SK456", conn.username)
	assert.Equal(t, "keysecret", conn.password)
	assert.Equal(t, "AC123", conn.AccountSid())
}

// Synthetic: credentials from the environment; the API key wins over the
// auth token.
func TestNewConnectionFromEnvironment(t *testing.T) {
	clearTwilioEnv(t)
	t.Setenv("TWILIO_ACCOUNT_SID", "AC789")
	t.Setenv("TWILIO_API_KEY", "SK789")
	t.Setenv("TWILIO_API_SECRET", "envsecret")
	t.Setenv("TWILIO_AUTH_TOKEN", "not-used-with-a-key")
	conn, err := NewTwilioConnection(1, &inventory.Asset{}, &inventory.Config{Options: map[string]string{}})
	require.NoError(t, err)
	assert.Equal(t, "SK789", conn.username)
	assert.Equal(t, "envsecret", conn.password)
}

// Synthetic: missing or malformed credentials; no target needed.
func TestNewConnectionRejectsMissingCredentials(t *testing.T) {
	clearTwilioEnv(t)
	_, err := NewTwilioConnection(1, &inventory.Asset{}, &inventory.Config{Options: map[string]string{}})
	assert.ErrorContains(t, err, "account SID")

	_, err = NewTwilioConnection(1, &inventory.Asset{}, &inventory.Config{Options: map[string]string{OptionAccountSid: "AC1"}})
	assert.ErrorContains(t, err, "auth token")

	_, err = NewTwilioConnection(1, &inventory.Asset{}, &inventory.Config{Options: map[string]string{OptionAccountSid: "AC1", OptionAPIKey: "SK1"}})
	assert.ErrorContains(t, err, "API key secret")

	// An API key SID in place of the account SID is refused.
	_, err = NewTwilioConnection(1, &inventory.Asset{}, &inventory.Config{
		Options:     map[string]string{OptionAccountSid: "SK1"},
		Credentials: []*vault.Credential{vault.NewPasswordCredential("", "x")},
	})
	assert.ErrorContains(t, err, "account SID")
}
