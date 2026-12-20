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

func TestEdgeJobs(t *testing.T) {
	// Measured: see accessDenied, a standard user's key reading /api/edge_jobs.
	t.Run("a refusal is Forbidden with structured errors on", func(t *testing.T) {
		setFeature(t, mql.StructuredErrors)
		res, err := testPortainer(t, "/edge_jobs", accessDenied).edgeJobs()
		assert.Nil(t, res)
		require.Error(t, err)
		assert.True(t, errors.Is(err, llx.ErrForbidden), "want Forbidden, got %v", err)
	})

	// Measured: see edgeDisabled.
	t.Run("Edge Compute switched off is NotApplicable with structured errors on", func(t *testing.T) {
		setFeature(t, mql.StructuredErrors)
		_, err := testPortainer(t, "/edge_jobs", edgeDisabled).edgeJobs()
		assert.Equal(t, llx.ErrorKind_ERROR_KIND_NOT_APPLICABLE, llx.KindOf(err), "got %v", err)
	})

	t.Run("both stay the v13 null with structured errors off", func(t *testing.T) {
		setFeature(t, mql.ResourceContext)
		for _, h := range []http.HandlerFunc{accessDenied, edgeDisabled} {
			p := testPortainer(t, "/edge_jobs", h)
			res, err := p.edgeJobs()
			require.NoError(t, err)
			assert.Nil(t, res)
			assert.Equal(t, plugin.StateIsNull|plugin.StateIsSet, p.EdgeJobs.State)
		}
	})

	// Synthetic: a server failure is not a refusal; no target showed this.
	t.Run("a server error is returned unclassified", func(t *testing.T) {
		setFeature(t, mql.ResourceContext)
		_, err := testPortainer(t, "/edge_jobs", serverError).edgeJobs()
		require.Error(t, err)
		assert.Equal(t, llx.ErrorKind_ERROR_KIND_UNSPECIFIED, llx.KindOf(err), "got %v", err)
	})

	// Measured: Portainer CE 2.45.6, 2026-12-20. An administrator's key reading
	// GET /api/edge_jobs with Edge Compute switched on, read with curl.
	t.Run("an administrator reads the Edge jobs", func(t *testing.T) {
		setFeature(t, mql.StructuredErrors)
		res, err := testPortainer(t, "/edge_jobs", respond(http.StatusOK, `[]`)).edgeJobs()
		require.NoError(t, err)
		assert.NotNil(t, res)
		assert.Empty(t, res)
	})
}
