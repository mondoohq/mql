// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"net/http"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql"
	"go.mondoo.com/mql/llx"
)

func TestLicenses(t *testing.T) {
	// Measured: Portainer CE 2.45.6, 2026-12-20. GET /api/licenses with an
	// administrator's or a standard user's key, read with curl: CE has no such
	// route.
	absent := respond(http.StatusNotFound, "404 page not found\n")

	t.Run("Community Edition is NotApplicable with structured errors on", func(t *testing.T) {
		setFeature(t, mql.StructuredErrors)
		res, err := testPortainer(t, "/licenses", absent).licenses()
		assert.Nil(t, res)
		assert.Equal(t, llx.ErrorKind_ERROR_KIND_NOT_APPLICABLE, llx.KindOf(err), "got %v", err)
	})

	// Synthetic: a Business Edition refusal; no target showed this.
	t.Run("a refusal is Forbidden with structured errors on", func(t *testing.T) {
		setFeature(t, mql.StructuredErrors)
		_, err := testPortainer(t, "/licenses", accessDenied).licenses()
		assert.Equal(t, llx.ErrorKind_ERROR_KIND_FORBIDDEN, llx.KindOf(err), "got %v", err)
	})

	t.Run("Community Edition stays the v13 empty list with structured errors off", func(t *testing.T) {
		setFeature(t, mql.ResourceContext)
		res, err := testPortainer(t, "/licenses", absent).licenses()
		require.NoError(t, err)
		assert.NotNil(t, res)
		assert.Empty(t, res)
	})
}
