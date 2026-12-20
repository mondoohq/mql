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
)

func TestEdgeGroupsAndStacks(t *testing.T) {
	lists := map[string]func(*mqlPortainer) ([]any, error){
		"/edge_groups": (*mqlPortainer).edgeGroups,
		"/edge_stacks": (*mqlPortainer).edgeStacks,
	}
	for path, list := range lists {
		t.Run(path, func(t *testing.T) {
			// Measured: see accessDenied, a standard user's key.
			t.Run("a refusal is Forbidden with structured errors on", func(t *testing.T) {
				setFeature(t, mql.StructuredErrors)
				res, err := list(testPortainer(t, path, accessDenied))
				assert.Nil(t, res)
				require.Error(t, err)
				assert.True(t, errors.Is(err, llx.ErrForbidden), "want Forbidden, got %v", err)
			})

			// Measured: see edgeDisabled.
			t.Run("Edge Compute switched off is NotApplicable with structured errors on", func(t *testing.T) {
				setFeature(t, mql.StructuredErrors)
				_, err := list(testPortainer(t, path, edgeDisabled))
				assert.Equal(t, llx.ErrorKind_ERROR_KIND_NOT_APPLICABLE, llx.KindOf(err), "got %v", err)
			})

			// Measured: the refusal and the 503 above. Synthetic: the server
			// error; no target showed one.
			t.Run("every failure stays the v13 empty list with structured errors off", func(t *testing.T) {
				setFeature(t, mql.ResourceContext)
				for _, h := range []http.HandlerFunc{accessDenied, edgeDisabled, serverError} {
					res, err := list(testPortainer(t, path, h))
					require.NoError(t, err)
					assert.NotNil(t, res)
					assert.Empty(t, res)
				}
			})

			// Synthetic: a server failure is not a refusal; no target showed this.
			t.Run("a server error is returned unclassified with structured errors on", func(t *testing.T) {
				setFeature(t, mql.StructuredErrors)
				_, err := list(testPortainer(t, path, serverError))
				require.Error(t, err)
				assert.Equal(t, llx.ErrorKind_ERROR_KIND_UNSPECIFIED, llx.KindOf(err), "got %v", err)
			})
		})
	}
}
