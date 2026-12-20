// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"errors"
	"net/http"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
)

func TestRoles(t *testing.T) {
	// Measured: see accessDenied, a standard user's key reading /api/roles.
	t.Run("a refusal is Forbidden with structured errors on", func(t *testing.T) {
		setFeature(t, mql.StructuredErrors)
		res, err := testPortainer(t, "/roles", accessDenied).roles()
		assert.Nil(t, res)
		require.Error(t, err)
		assert.True(t, errors.Is(err, llx.ErrForbidden), "want Forbidden, got %v", err)
	})

	t.Run("a refusal stays the v13 null with structured errors off", func(t *testing.T) {
		setFeature(t, mql.ResourceContext)
		p := testPortainer(t, "/roles", accessDenied)
		res, err := p.roles()
		require.NoError(t, err)
		assert.Nil(t, res)
		assert.Equal(t, plugin.StateIsNull|plugin.StateIsSet, p.Roles.State)
	})

	// Measured: see invalidToken. Synthetic: the key being rejected only after
	// connect; the connection checks the key first, so no scan showed this.
	t.Run("a rejected token is Unauthenticated", func(t *testing.T) {
		setFeature(t, mql.StructuredErrors)
		_, err := testPortainer(t, "/roles", invalidToken).roles()
		assert.Equal(t, llx.ErrorKind_ERROR_KIND_UNAUTHENTICATED, llx.KindOf(err), "got %v", err)
	})

	// Synthetic: a server failure is not a refusal and is returned
	// unclassified with the flag on or off; no target showed this.
	t.Run("a server error is returned unclassified", func(t *testing.T) {
		for _, f := range []mql.Feature{mql.ResourceContext, mql.StructuredErrors} {
			setFeature(t, f)
			_, err := testPortainer(t, "/roles", serverError).roles()
			require.Error(t, err)
			assert.Equal(t, llx.ErrorKind_ERROR_KIND_UNSPECIFIED, llx.KindOf(err), "got %v", err)
		}
	})

	// Measured: Portainer CE 2.45.6, 2026-12-20. An administrator's key reading
	// GET /api/roles, read with curl: CE defines no roles.
	t.Run("an administrator reads the roles", func(t *testing.T) {
		setFeature(t, mql.StructuredErrors)
		res, err := testPortainer(t, "/roles", respond(http.StatusOK, `[]`)).roles()
		require.NoError(t, err)
		assert.NotNil(t, res)
		assert.Empty(t, res)
	})
}
