// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package connection

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/inventory"
	"go.mondoo.com/mql/providers-sdk/v1/vault"
)

func expectedAccountID(apiKey string) string {
	sum := sha256.Sum256([]byte(apiKey))
	return hex.EncodeToString(sum[:])[:16]
}

func TestNewNextdnsConnection_AccountIDDerivation(t *testing.T) {
	// Ensure the environment never leaks a real key into the config-credential cases.
	t.Setenv("NEXTDNS_API_KEY", "")

	t.Run("account id is the truncated sha256 fingerprint of the key", func(t *testing.T) {
		conf := &inventory.Config{
			Credentials: []*vault.Credential{vault.NewPasswordCredential("", "secret-key")},
		}
		conn, err := NewNextdnsConnection(1, &inventory.Asset{}, conf)
		require.NoError(t, err)

		id := conn.AccountID()
		assert.Len(t, id, 16)
		assert.Equal(t, expectedAccountID("secret-key"), id)
	})

	t.Run("id is deterministic and distinct per key", func(t *testing.T) {
		mk := func(key string) string {
			conf := &inventory.Config{
				Credentials: []*vault.Credential{vault.NewPasswordCredential("", key)},
			}
			conn, err := NewNextdnsConnection(1, &inventory.Asset{}, conf)
			require.NoError(t, err)
			return conn.AccountID()
		}

		assert.Equal(t, mk("key-a"), mk("key-a"), "same key must yield the same account id")
		assert.NotEqual(t, mk("key-a"), mk("key-b"), "different keys must yield different account ids")
	})

	t.Run("config credential is preferred over the environment", func(t *testing.T) {
		t.Setenv("NEXTDNS_API_KEY", "env-key")
		conf := &inventory.Config{
			Credentials: []*vault.Credential{vault.NewPasswordCredential("", "config-key")},
		}
		conn, err := NewNextdnsConnection(1, &inventory.Asset{}, conf)
		require.NoError(t, err)
		assert.Equal(t, expectedAccountID("config-key"), conn.AccountID())
	})

	t.Run("falls back to the environment when no config credential is present", func(t *testing.T) {
		t.Setenv("NEXTDNS_API_KEY", "env-key")
		conn, err := NewNextdnsConnection(1, &inventory.Asset{}, &inventory.Config{})
		require.NoError(t, err)
		assert.Equal(t, expectedAccountID("env-key"), conn.AccountID())
	})

	t.Run("errors when no key is available anywhere", func(t *testing.T) {
		t.Setenv("NEXTDNS_API_KEY", "")
		_, err := NewNextdnsConnection(1, &inventory.Asset{}, &inventory.Config{})
		require.Error(t, err)
	})
}

func TestNextdnsConnection_ProfileID(t *testing.T) {
	t.Setenv("NEXTDNS_API_KEY", "some-key")

	t.Run("empty when the connection is account-scoped", func(t *testing.T) {
		conn, err := NewNextdnsConnection(1, &inventory.Asset{}, &inventory.Config{})
		require.NoError(t, err)
		assert.Equal(t, "", conn.ProfileID())
	})

	t.Run("returns the scoped profile option", func(t *testing.T) {
		conf := &inventory.Config{Options: map[string]string{OptionProfile: "abc123"}}
		conn, err := NewNextdnsConnection(1, &inventory.Asset{}, conf)
		require.NoError(t, err)
		assert.Equal(t, "abc123", conn.ProfileID())
	})
}

func TestGetReturnsAPIError(t *testing.T) {
	// Synthetic: the error body documented at docs.nextdns.io (responses).
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusForbidden)
		_, _ = w.Write([]byte(`{"errors":[{"code":"insufficientRole"}]}`))
	}))
	defer srv.Close()

	t.Setenv("NEXTDNS_API_KEY", "test-key")
	conn, err := NewNextdnsConnection(1, &inventory.Asset{}, &inventory.Config{Options: map[string]string{"base-url": srv.URL}})
	require.NoError(t, err)

	err = conn.Get(t.Context(), "/profiles/abc123/access", nil)
	var apiErr *APIError
	require.True(t, errors.As(err, &apiErr), "got %v", err)
	assert.Equal(t, http.StatusForbidden, apiErr.StatusCode)
	assert.Equal(t, "insufficientRole", apiErr.Code)
	assert.Equal(t, "/profiles/abc123/access", apiErr.Path)
}

func TestClassify(t *testing.T) {
	// Synthetic: the statuses and codes documented at docs.nextdns.io (responses).
	cases := []struct {
		name string
		err  error
		want error
	}{
		{"insufficient role", newAPIError("/p", 403, []byte(`{"errors":[{"code":"insufficientRole"}]}`)), llx.ErrForbidden},
		{"missing key", newAPIError("/p", 403, []byte(`{"errors":[{"code":"authRequired"}]}`)), llx.ErrUnauthenticated},
		{"rate limit", newAPIError("/p", 429, []byte(`{"errors":[{"code":"rateLimit"}]}`)), llx.ErrTooManyRequests},
		{"wrapped", fmt.Errorf("outer: %w", newAPIError("/p", 403, nil)), llx.ErrForbidden},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			assert.True(t, errors.Is(Classify(c.err), c.want), "got kind %v", llx.KindOf(Classify(c.err)))
		})
	}

	// Synthetic: a 404 and a transport error stay unclassified.
	assert.Equal(t, llx.ErrorKind_ERROR_KIND_UNSPECIFIED, llx.KindOf(Classify(newAPIError("/p", 404, nil))))
	transport := errors.New("connection refused")
	assert.Equal(t, transport, Classify(transport))
}
