// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestRolesRefused(t *testing.T) {
	// Synthetic: the roles API exists only on Enterprise and Cloud, and no such
	// target was available; the body follows the shape Grafana OSS uses for
	// other refusals.
	rolesDenied := `{"message":"You'll need additional permissions to perform this action. Permissions needed: roles:read","title":"Access denied"}`

	t.Run("403 without structured errors returns an empty list", func(t *testing.T) {
		setStructuredErrors(t, false)
		srv := statusServer(t, http.StatusForbidden, rolesDenied)
		g := &mqlGrafana{MqlRuntime: newTestRuntime(t, srv.URL)}
		list, err := g.roles()
		require.NoError(t, err)
		assert.Empty(t, list)
	})
	t.Run("403 with structured errors is forbidden", func(t *testing.T) {
		setStructuredErrors(t, true)
		srv := statusServer(t, http.StatusForbidden, rolesDenied)
		g := &mqlGrafana{MqlRuntime: newTestRuntime(t, srv.URL)}
		list, err := g.roles()
		assertForbidden(t, err, "roles:read")
		assert.Nil(t, list)
	})
	t.Run("404 with structured errors is an empty list", func(t *testing.T) {
		// Measured: grafana/grafana 13.4.0 (Docker, OSS), 2026-12-09: the
		// endpoint does not exist and answers 404.
		setStructuredErrors(t, true)
		srv := statusServer(t, http.StatusNotFound, `{"message":"Not found"}`)
		g := &mqlGrafana{MqlRuntime: newTestRuntime(t, srv.URL)}
		list, err := g.roles()
		require.NoError(t, err)
		assert.Empty(t, list)
	})
}

func TestRolePermissions(t *testing.T) {
	// Synthetic: the responses are the examples in Grafana's HTTP API reference
	// (Role-based access control API, "Get all roles" and "Get a role"), cut to
	// the fields read. The API needs an Enterprise license and no such target
	// was available.
	const (
		list = `[{"version":4,"uid":"6dNwJq57z","name":"fixed:reports:writer","displayName":"Report writer","group":"Reports","updated":"2021-11-19T10:48:00+01:00","created":"2021-11-19T10:48:00+01:00","global":false}]`
		role = `{"version":4,"uid":"6dNwJq57z","name":"fixed:reports:writer","permissions":[{"action":"reports:delete","scope":"reports:*"},{"action":"reports:create","scope":""},{"action":"reports:read","scope":"reports:id:1"},{"action":"reports:read","scope":"reports:id:2"}]}`
	)
	read := func(t *testing.T, status int, body string) *mqlGrafanaRole {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/api/access-control/roles" {
				_, _ = w.Write([]byte(list))
				return
			}
			assert.Equal(t, "/api/access-control/roles/6dNwJq57z", r.URL.Path)
			w.WriteHeader(status)
			_, _ = w.Write([]byte(body))
		}))
		t.Cleanup(srv.Close)
		roles, err := (&mqlGrafana{MqlRuntime: newTestRuntime(t, srv.URL)}).roles()
		require.NoError(t, err)
		require.Len(t, roles, 1)
		return roles[0].(*mqlGrafanaRole)
	}

	t.Run("read from the single role", func(t *testing.T) {
		perms := read(t, http.StatusOK, role).GetPermissions()
		require.NoError(t, perms.Error)
		assert.Equal(t, map[string]any{
			"reports:delete": []any{"reports:*"},
			"reports:create": []any{},
			"reports:read":   []any{"reports:id:1", "reports:id:2"},
		}, perms.Data)
	})
	t.Run("refusal is an error, not an empty map", func(t *testing.T) {
		perms := read(t, http.StatusForbidden, `{"message":"Access denied"}`).GetPermissions()
		assertForbidden(t, perms.Error, "roles:read")
	})
}
