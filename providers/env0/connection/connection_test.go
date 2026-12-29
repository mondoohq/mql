// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package connection

import (
	"context"
	"encoding/json"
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

func jsonDecode(r *http.Request, out any) error {
	return json.NewDecoder(r.Body).Decode(out)
}

// Synthetic: OrganizationApi.FindOrganizations.Response of
// https://docs.envzero.com/api-reference/organization/list-organizations.md
func TestPickOrganization(t *testing.T) {
	id, err := pickOrganization([]organization{{ID: "org-1", Name: "Acme"}})
	require.NoError(t, err)
	assert.Equal(t, "org-1", id)

	_, err = pickOrganization(nil)
	assert.ErrorContains(t, err, "does not belong to any organization")

	_, err = pickOrganization([]organization{{ID: "org-1", Name: "Acme"}, {ID: "org-2", Name: "Beta"}})
	assert.ErrorContains(t, err, "--organization-id")
	assert.ErrorContains(t, err, "Beta (org-2)")

	// IpBlockedOrganization: {ipBlocked: true, id, name}
	_, err = pickOrganization([]organization{{ID: "org-1", Name: "Acme", IPBlocked: true}})
	assert.ErrorContains(t, err, "blocks requests from this IP address")
	assert.ErrorIs(t, err, llx.ErrForbidden)
}

func TestOrganizationIDDiscoveredOnce(t *testing.T) {
	calls := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		fmt.Fprint(w, `[{"id":"org-9","name":"Acme","mode":"paying","role":"Admin","createdBy":"u","projectCustomFlowsPolicy":"MERGE_WITH_TEMPLATES"}]`)
	}))
	defer srv.Close()

	conf := &inventory.Config{
		Options:     map[string]string{OptionAPIEndpoint: srv.URL},
		Credentials: []*vault.Credential{vault.NewPasswordCredential("k", "s")},
	}
	t.Setenv(EnvOrganizationID, "")
	conn, err := NewEnv0Connection(1, &inventory.Asset{}, conf)
	require.NoError(t, err)

	id, err := conn.OrganizationID(context.Background())
	require.NoError(t, err)
	assert.Equal(t, "org-9", id)
	assert.Equal(t, "Acme", conn.OrganizationName(context.Background(), id))
	_, _ = conn.OrganizationID(context.Background())
	assert.Equal(t, 1, calls)
}

func TestNewConnectionCredentials(t *testing.T) {
	t.Run("from the inventory credential", func(t *testing.T) {
		t.Setenv(EnvAPIKey, "env-key")
		t.Setenv(EnvAPISecret, "e")
		conf := &inventory.Config{Credentials: []*vault.Credential{vault.NewPasswordCredential("flag-key", "f")}}
		conn, err := NewEnv0Connection(1, &inventory.Asset{}, conf)
		require.NoError(t, err)
		assert.Equal(t, "flag-key", conn.apiKey)
		assert.Equal(t, "f", conn.apiSecret)
		assert.Equal(t, DefaultAPIEndpoint, conn.baseURL)
	})

	t.Run("from the environment", func(t *testing.T) {
		t.Setenv(EnvAPIKey, "env-key")
		t.Setenv(EnvAPISecret, "e")
		t.Setenv(EnvOrganizationID, "org-env")
		t.Setenv(EnvAPIEndpoint, "https://api.example.test/")
		conn, err := NewEnv0Connection(1, &inventory.Asset{}, &inventory.Config{})
		require.NoError(t, err)
		assert.Equal(t, "env-key", conn.apiKey)
		assert.Equal(t, "org-env", conn.orgID)
		assert.Equal(t, "https://api.example.test", conn.baseURL)
	})

	t.Run("missing", func(t *testing.T) {
		t.Setenv(EnvAPIKey, "")
		t.Setenv(EnvAPISecret, "")
		_, err := NewEnv0Connection(1, &inventory.Asset{}, &inventory.Config{})
		assert.ErrorContains(t, err, "ENV0_API_KEY")
	})
}

// Synthetic: a memoized value is built once, and a failed build is retried;
// no target showed this.
func TestMemo(t *testing.T) {
	conn := testConnection(t, "http://127.0.0.1:0")
	builds := 0
	build := func() (any, error) {
		builds++
		if builds == 1 {
			return nil, errors.New("boom")
		}
		return builds, nil
	}

	_, err := conn.Memo("k", build)
	require.Error(t, err)
	v, err := conn.Memo("k", build)
	require.NoError(t, err)
	assert.Equal(t, 2, v, "a failed build is not kept")
	v, err = conn.Memo("k", build)
	require.NoError(t, err)
	assert.Equal(t, 2, v)
	assert.Equal(t, 2, builds, "a successful build is reused")
}

// Synthetic: an API key the organization list refuses; no target showed this.
func TestOrganizationIDRejectedKey(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusUnauthorized)
	}))
	defer srv.Close()
	t.Setenv(EnvOrganizationID, "")
	conn, err := NewEnv0Connection(1, &inventory.Asset{}, &inventory.Config{
		Options:     map[string]string{OptionAPIEndpoint: srv.URL},
		Credentials: []*vault.Credential{vault.NewPasswordCredential("k", "s")},
	})
	require.NoError(t, err)

	_, err = conn.OrganizationID(context.Background())
	assert.ErrorIs(t, err, llx.ErrUnauthenticated)
}
