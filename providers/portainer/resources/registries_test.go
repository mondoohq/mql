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

func TestRegistries(t *testing.T) {
	// Measured: see accessDenied, a standard user's key reading /api/registries.
	t.Run("a refusal is Forbidden with structured errors on", func(t *testing.T) {
		setFeature(t, mql.StructuredErrors)
		res, err := testPortainer(t, "/registries", accessDenied).registries()
		assert.Nil(t, res)
		require.Error(t, err)
		assert.True(t, errors.Is(err, llx.ErrForbidden), "want Forbidden, got %v", err)
	})

	t.Run("a refusal stays the v13 null with structured errors off", func(t *testing.T) {
		setFeature(t, mql.ResourceContext)
		p := testPortainer(t, "/registries", accessDenied)
		res, err := p.registries()
		require.NoError(t, err)
		assert.Nil(t, res)
		assert.Equal(t, plugin.StateIsNull|plugin.StateIsSet, p.Registries.State)
	})

	// Synthetic: a server failure is not a refusal; no target showed this.
	t.Run("a server error is returned unclassified", func(t *testing.T) {
		setFeature(t, mql.StructuredErrors)
		_, err := testPortainer(t, "/registries", serverError).registries()
		require.Error(t, err)
		assert.Equal(t, llx.ErrorKind_ERROR_KIND_UNSPECIFIED, llx.KindOf(err), "got %v", err)
	})

	// Synthetic: one registry, in the shape TestDecodeRegistryPayload decodes;
	// the measured instance had none configured.
	t.Run("an administrator reads the registries", func(t *testing.T) {
		setFeature(t, mql.StructuredErrors)
		res, err := testPortainer(t, "/registries", respond(http.StatusOK,
			`[{"Id":4,"Name":"cep-registry","Type":3,"URL":"registry.example.com","Authentication":true,"Username":"cep"}]`)).registries()
		require.NoError(t, err)
		require.Len(t, res, 1)
		reg := res[0].(*mqlPortainerRegistry)
		assert.Equal(t, int64(4), reg.Id.Data)
		assert.Equal(t, "cep-registry", reg.Name.Data)
	})
}
