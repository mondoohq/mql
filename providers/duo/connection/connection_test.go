// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package connection

import (
	"errors"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/providers-sdk/v1/inventory"
	"go.mondoo.com/mql/providers-sdk/v1/vault"
)

// Synthetic: the hostname forms a user may paste from the Admin Panel.
func TestNormalizeHostname(t *testing.T) {
	for in, want := range map[string]string{
		"api-1234abcd.duosecurity.com":          "api-1234abcd.duosecurity.com",
		"https://api-1234abcd.duosecurity.com":  "api-1234abcd.duosecurity.com",
		"https://API-1234ABCD.duosecurity.com/": "api-1234abcd.duosecurity.com",
		"  api-1234abcd.duosecurity.com  ":      "api-1234abcd.duosecurity.com",
	} {
		got, err := NormalizeHostname(in)
		require.NoError(t, err, in)
		assert.Equal(t, want, got, in)
	}
	for _, in := range []string{"", "https://", "https://api-1234abcd.duosecurity.com/admin/v1", "https://user:pw@api-1234abcd.duosecurity.com"} {
		_, err := NormalizeHostname(in)
		assert.Error(t, err, in)
	}
}

func clearDuoEnv(t *testing.T) {
	t.Setenv(DUO_API_HOSTNAME_VAR, "")
	t.Setenv(DUO_INTEGRATION_KEY_VAR, "")
	t.Setenv(DUO_SECRET_KEY_VAR, "")
}

// Synthetic: the integration key rides on the credential's user, the secret
// key on its secret, as the CLI parser stores them.
func TestNewConnectionFromCredential(t *testing.T) {
	clearDuoEnv(t)
	conn, err := NewDuoConnection(1, &inventory.Asset{}, &inventory.Config{
		Options: map[string]string{OPTION_API_HOSTNAME: "https://api-1234abcd.duosecurity.com"},
		Credentials: []*vault.Credential{
			vault.NewPasswordCredential("DIXXXXXXXXXXXXXXXXXX", "secret"),
		},
	})
	require.NoError(t, err)
	assert.Equal(t, "api-1234abcd.duosecurity.com", conn.ApiHostname())
	assert.Equal(t, "//platformid.api.mondoo.app/runtime/duo/apihost/api-1234abcd.duosecurity.com", PlatformID(conn.ApiHostname()))
}

// Synthetic: environment variables fill what the flags leave out.
func TestNewConnectionFromEnvironment(t *testing.T) {
	t.Setenv(DUO_API_HOSTNAME_VAR, "api-1234abcd.duosecurity.com")
	t.Setenv(DUO_INTEGRATION_KEY_VAR, "DIXXXXXXXXXXXXXXXXXX")
	t.Setenv(DUO_SECRET_KEY_VAR, "secret")
	conn, err := NewDuoConnection(1, &inventory.Asset{}, &inventory.Config{})
	require.NoError(t, err)
	assert.Equal(t, "api-1234abcd.duosecurity.com", conn.ApiHostname())
}

// Synthetic: a missing secret key or hostname fails before any request.
func TestNewConnectionRequiresKeysAndHost(t *testing.T) {
	clearDuoEnv(t)
	_, err := NewDuoConnection(1, &inventory.Asset{}, &inventory.Config{
		Options: map[string]string{
			OPTION_API_HOSTNAME:    "api-1234abcd.duosecurity.com",
			OPTION_INTEGRATION_KEY: "DIXXXXXXXXXXXXXXXXXX",
		},
	})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "secret key")

	_, err = NewDuoConnection(1, &inventory.Asset{}, &inventory.Config{
		Credentials: []*vault.Credential{vault.NewPasswordCredential("DIXXXXXXXXXXXXXXXXXX", "secret")},
	})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "hostname")
}

// Synthetic: Cached runs the fetch once for a value.
func TestCachedRunsOnce(t *testing.T) {
	clearDuoEnv(t)
	conn, err := NewDuoConnection(1, &inventory.Asset{}, &inventory.Config{
		Host:        "api-1234abcd.duosecurity.com",
		Credentials: []*vault.Credential{vault.NewPasswordCredential("DIXXXXXXXXXXXXXXXXXX", "secret")},
	})
	require.NoError(t, err)
	calls := 0
	for i := 0; i < 3; i++ {
		v, err := conn.Cached("k", func() (any, error) { calls++; return calls, nil })
		require.NoError(t, err)
		assert.Equal(t, 1, v)
	}
	assert.Equal(t, 1, calls)
}

// Synthetic: a failed fetch is not memoized; the next call fetches again and
// its value is then kept.
func TestCachedRetriesAfterError(t *testing.T) {
	clearDuoEnv(t)
	conn, err := NewDuoConnection(1, &inventory.Asset{}, &inventory.Config{
		Host:        "api-1234abcd.duosecurity.com",
		Credentials: []*vault.Credential{vault.NewPasswordCredential("DIXXXXXXXXXXXXXXXXXX", "secret")},
	})
	require.NoError(t, err)
	calls := 0
	fetch := func() (any, error) {
		calls++
		if calls == 1 {
			return nil, errors.New("503")
		}
		return calls, nil
	}
	_, err = conn.Cached("k", fetch)
	require.Error(t, err)
	v, err := conn.Cached("k", fetch)
	require.NoError(t, err)
	assert.Equal(t, 2, v)
	v, err = conn.Cached("k", fetch)
	require.NoError(t, err)
	assert.Equal(t, 2, v)
	assert.Equal(t, 2, calls)
}
