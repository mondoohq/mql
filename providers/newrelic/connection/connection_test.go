// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package connection

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/inventory"
	mondoovault "go.mondoo.com/mql/providers-sdk/v1/vault"
)

func passwordConf(secret string, options map[string]string) *inventory.Config {
	conf := &inventory.Config{Type: "newrelic", Options: options}
	if secret != "" {
		conf.Credentials = append(conf.Credentials, &mondoovault.Credential{
			Type:   mondoovault.CredentialType_password,
			Secret: []byte(secret),
		})
	}
	return conf
}

// Synthetic: missing and malformed connection options; no live account showed
// this.
func TestNewConnectionRequiresCredentialsAndAccount(t *testing.T) {
	t.Setenv("NEW_RELIC_API_KEY", "")
	t.Setenv("NEW_RELIC_ACCOUNT_ID", "")
	t.Setenv("NEW_RELIC_REGION", "")

	t.Run("no key", func(t *testing.T) {
		_, err := NewNewrelicConnection(1, &inventory.Asset{}, passwordConf("", map[string]string{OptionAccountID: "1234567"}))
		require.Error(t, err)
		assert.Contains(t, err.Error(), "user API key")
	})

	t.Run("no account", func(t *testing.T) {
		_, err := NewNewrelicConnection(1, &inventory.Asset{}, passwordConf("NRAK-X", nil))
		require.Error(t, err)
		assert.Contains(t, err.Error(), "account ID")
	})

	// A non-numeric account ID has to be refused here. Passed through to
	// NerdGraph it would fail deep inside one query and read as an account with
	// no keys and no alert policies.
	t.Run("non-numeric account", func(t *testing.T) {
		_, err := NewNewrelicConnection(1, &inventory.Asset{}, passwordConf("NRAK-X", map[string]string{OptionAccountID: "my-account"}))
		require.Error(t, err)
		assert.Contains(t, err.Error(), "must be numeric")
	})

	t.Run("zero account", func(t *testing.T) {
		_, err := NewNewrelicConnection(1, &inventory.Asset{}, passwordConf("NRAK-X", map[string]string{OptionAccountID: "0"}))
		require.Error(t, err)
		assert.Contains(t, err.Error(), "positive number")
	})

	t.Run("unknown region", func(t *testing.T) {
		_, err := NewNewrelicConnection(1, &inventory.Asset{}, passwordConf("NRAK-X", map[string]string{
			OptionAccountID: "1234567",
			OptionRegion:    "apac",
		}))
		require.Error(t, err)
		assert.Contains(t, err.Error(), "unknown New Relic region")
	})
}

// Synthetic: options and environment variables; no live account showed this.
func TestNewConnectionUsesOptionsAndEnvironment(t *testing.T) {
	t.Setenv("NEW_RELIC_API_KEY", "NRAK-FROM-ENV")
	t.Setenv("NEW_RELIC_ACCOUNT_ID", "7654321")
	t.Setenv("NEW_RELIC_REGION", "eu")

	t.Run("environment only", func(t *testing.T) {
		conn, err := NewNewrelicConnection(1, &inventory.Asset{}, &inventory.Config{Type: "newrelic"})
		require.NoError(t, err)
		assert.Equal(t, 7654321, conn.AccountID())
		assert.Equal(t, RegionEU, conn.Region())
		assert.Equal(t, endpointEU, conn.Client().Endpoint())
	})

	// Explicit options win over the environment, so a shell that happens to
	// carry another account's variables cannot silently redirect a scan.
	t.Run("options win", func(t *testing.T) {
		conn, err := NewNewrelicConnection(1, &inventory.Asset{}, passwordConf("NRAK-FROM-FLAG", map[string]string{
			OptionAccountID: " 1234567 ",
			OptionRegion:    "us",
		}))
		require.NoError(t, err)
		assert.Equal(t, 1234567, conn.AccountID())
		assert.Equal(t, RegionUS, conn.Region())
		assert.Equal(t, endpointUS, conn.Client().Endpoint())
	})
}

// Synthetic: credentials and options in the connection config; no live account
// showed this.
func TestCredentialFromConf(t *testing.T) {
	assert.Equal(t, "", credentialFromConf(nil))
	assert.Equal(t, "", credentialFromConf(&inventory.Config{}))
	assert.Equal(t, "", credentialFromConf(&inventory.Config{
		Credentials: []*mondoovault.Credential{nil, {Type: mondoovault.CredentialType_password}},
	}), "an empty secret is not a credential")
	assert.Equal(t, "NRAK-X", credentialFromConf(passwordConf("NRAK-X", nil)))

	// A credential of another kind is not a New Relic key and must not be used
	// as one.
	assert.Equal(t, "", credentialFromConf(&inventory.Config{
		Credentials: []*mondoovault.Credential{{
			Type:   mondoovault.CredentialType_ssh_agent,
			Secret: []byte("not-a-key"),
		}},
	}))
}

// Synthetic: concurrent callers of one key; no live account showed this.
func TestMemoizeRunsOnce(t *testing.T) {
	conn := &NewrelicConnection{}

	var calls atomic.Int64
	fetch := func() (any, error) {
		calls.Add(1)
		return "value", nil
	}

	var wg sync.WaitGroup
	for i := 0; i < 20; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			val, err := conn.Memoize("k", fetch)
			assert.NoError(t, err)
			assert.Equal(t, "value", val)
		}()
	}
	wg.Wait()

	assert.Equal(t, int64(1), calls.Load())
}

// A failure is cached too. Without that, a permission failure would be retried
// by every field that touches the list, turning one refusal into a burst.
//
// Synthetic: a fetch that fails; no live account showed this.
func TestMemoizeCachesFailure(t *testing.T) {
	conn := &NewrelicConnection{}

	var calls atomic.Int64
	fetch := func() (any, error) {
		calls.Add(1)
		return nil, errors.New("boom")
	}

	for i := 0; i < 5; i++ {
		_, err := conn.Memoize("k", fetch)
		require.Error(t, err)
	}
	assert.Equal(t, int64(1), calls.Load())
}

// A transient failure is not kept, so the next caller fetches again.
//
// Synthetic: a fetch that is rate limited once; no live account showed this.
func TestMemoizeDropsTransientFailure(t *testing.T) {
	conn := &NewrelicConnection{}

	var calls atomic.Int64
	fetch := func() (any, error) {
		if calls.Add(1) == 1 {
			return nil, llx.TooManyRequests(errors.New("slow down"))
		}
		return "value", nil
	}

	_, err := conn.Memoize("k", fetch)
	require.Error(t, err)
	val, err := conn.Memoize("k", fetch)
	require.NoError(t, err)
	assert.Equal(t, "value", val)
	_, _ = conn.Memoize("k", fetch)
	assert.Equal(t, int64(2), calls.Load())
}

// Synthetic: transient and lasting kinds; no live account showed this.
func TestIsTransient(t *testing.T) {
	assert.True(t, IsTransient(llx.Unavailable(errors.New("x"))))
	assert.True(t, IsTransient(llx.TooManyRequests(errors.New("x"))))
	assert.True(t, IsTransient(transportFailure(t)))
	assert.True(t, IsTransient(context.DeadlineExceeded))
	assert.False(t, IsTransient(llx.Forbidden(errors.New("x"))))
	assert.False(t, IsTransient(errors.New("boom")))
	assert.False(t, IsTransient(nil))
}

// Synthetic: two keys; no live account showed this.
func TestMemoizeKeysAreIndependent(t *testing.T) {
	conn := &NewrelicConnection{}

	a, err := conn.Memoize("a", func() (any, error) { return 1, nil })
	require.NoError(t, err)
	b, err := conn.Memoize("b", func() (any, error) { return 2, nil })
	require.NoError(t, err)

	assert.Equal(t, 1, a)
	assert.Equal(t, 2, b)
}
