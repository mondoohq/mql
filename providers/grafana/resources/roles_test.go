// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"net/http"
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
