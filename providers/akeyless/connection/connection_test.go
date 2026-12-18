// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package connection

import (
	"errors"
	"net/http"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/providers-sdk/v1/inventory"
	"go.mondoo.com/mql/providers-sdk/v1/vault"
)

func clearEnv(t *testing.T) {
	for _, v := range []string{AKEYLESS_ACCESS_ID_VAR, AKEYLESS_ACCESS_KEY_VAR, AKEYLESS_TOKEN_VAR, AKEYLESS_GATEWAY_URL_VAR} {
		t.Setenv(v, "")
	}
}

func TestResolveCredentials(t *testing.T) {
	clearEnv(t)

	// Synthetic: nothing configured is an error that names every option.
	_, err := resolveCredentials(&inventory.Config{Options: map[string]string{}})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "--access-id")

	// Synthetic: an access ID without a key is not enough.
	_, err = resolveCredentials(&inventory.Config{Options: map[string]string{OPTION_ACCESS_ID: "p-1"}})
	require.Error(t, err)

	// Synthetic: flags.
	c, err := resolveCredentials(&inventory.Config{
		Options:     map[string]string{OPTION_ACCESS_ID: "p-1"},
		Credentials: []*vault.Credential{vault.NewPasswordCredential("", "k")},
	})
	require.NoError(t, err)
	assert.Equal(t, credentials{accessID: "p-1", accessKey: "k"}, c)

	// Synthetic: a token alone is enough.
	c, err = resolveCredentials(&inventory.Config{
		Options:     map[string]string{},
		Credentials: []*vault.Credential{{Type: vault.CredentialType_bearer, Secret: []byte("t-1")}},
	})
	require.NoError(t, err)
	assert.Equal(t, "t-1", c.token)

	// Synthetic: environment variables fill what the flags leave out, and a
	// flag wins over the environment.
	t.Setenv(AKEYLESS_ACCESS_ID_VAR, "p-env")
	t.Setenv(AKEYLESS_ACCESS_KEY_VAR, "k-env")
	c, err = resolveCredentials(&inventory.Config{Options: map[string]string{}})
	require.NoError(t, err)
	assert.Equal(t, credentials{accessID: "p-env", accessKey: "k-env"}, c)
	c, err = resolveCredentials(&inventory.Config{Options: map[string]string{OPTION_ACCESS_ID: "p-flag"}})
	require.NoError(t, err)
	assert.Equal(t, "p-flag", c.accessID)
}

func TestResolveGatewayURL(t *testing.T) {
	clearEnv(t)

	u, err := resolveGatewayURL(&inventory.Config{Options: map[string]string{}})
	require.NoError(t, err)
	assert.Equal(t, DefaultGatewayURL, u)

	// Synthetic: a customer gateway with a trailing slash.
	u, err = resolveGatewayURL(&inventory.Config{Options: map[string]string{OPTION_GATEWAY_URL: "https://gw.example.com:8081/"}})
	require.NoError(t, err)
	assert.Equal(t, "https://gw.example.com:8081", u)

	t.Setenv(AKEYLESS_GATEWAY_URL_VAR, "https://env.example.com")
	u, err = resolveGatewayURL(&inventory.Config{Options: map[string]string{}})
	require.NoError(t, err)
	assert.Equal(t, "https://env.example.com", u)

	// Synthetic: a host without a scheme is rejected rather than misread.
	_, err = resolveGatewayURL(&inventory.Config{Options: map[string]string{OPTION_GATEWAY_URL: "gw.example.com"}})
	require.Error(t, err)
}

func TestCachedKeepsRefusalNotTransientError(t *testing.T) {
	calls := 0
	fail := func(err error) func() ([]Role, error) {
		return func() ([]Role, error) { calls++; return nil, err }
	}
	ok := func() ([]Role, error) { calls++; return []Role{{Name: "r"}}, nil }

	// Synthetic: a 503 and a transport error are asked again on the next read.
	for _, transient := range []error{
		&APIError{StatusCode: http.StatusServiceUnavailable},
		&APIError{StatusCode: http.StatusTooManyRequests},
		errors.New("dial tcp: connection refused"),
	} {
		var c cached[[]Role]
		calls = 0
		_, err := c.get(fail(transient))
		require.Error(t, err)
		got, err := c.get(ok)
		require.NoError(t, err, "%v", transient)
		assert.Len(t, got, 1)
		assert.Equal(t, 2, calls)
	}

	// Synthetic: a 403 is kept, asking again gets the same answer.
	var c cached[[]Role]
	calls = 0
	_, err := c.get(fail(&APIError{StatusCode: http.StatusForbidden}))
	require.Error(t, err)
	_, err = c.get(ok)
	require.Error(t, err)
	assert.Equal(t, 1, calls)
}
