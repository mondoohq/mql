// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"errors"
	"net/http"
	"testing"

	"github.com/Azure/azure-sdk-for-go/sdk/azcore/to"
	web "github.com/Azure/azure-sdk-for-go/sdk/resourcemanager/appservice/armappservice/v6"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"go.mondoo.com/mql/llx"
)

func TestAiGatewayToMql(t *testing.T) {
	runtime := cacheIDTestRuntime()
	const id = "/subscriptions/s/resourceGroups/rg/providers/Microsoft.Web/aigateways/gw1"

	t.Run("entries without an id are skipped", func(t *testing.T) {
		// Synthetic: nil and id-less entries; no target showed this.
		r, err := aiGatewayToMql(runtime, nil)
		require.NoError(t, err)
		assert.Nil(t, r)
		r, err = aiGatewayToMql(runtime, &web.AIGateway{Name: to.Ptr("gw0")})
		require.NoError(t, err)
		assert.Nil(t, r)
	})

	t.Run("fields are read and absent properties stay null", func(t *testing.T) {
		// Synthetic: a gateway with no properties block; no target showed this.
		r, err := aiGatewayToMql(runtime, &web.AIGateway{
			ID:       to.Ptr(id),
			Name:     to.Ptr("gw1"),
			Location: to.Ptr("westeurope"),
			Tags:     map[string]*string{"env": to.Ptr("prod")},
		})
		require.NoError(t, err)
		require.NotNil(t, r)
		assert.Equal(t, "gw1", r.Name.Data)
		assert.Equal(t, "westeurope", r.Location.Data)
		assert.Equal(t, map[string]any{"env": "prod"}, r.Tags.Data)
		assert.True(t, r.AiGatewayId.IsNull())
	})

	t.Run("gateway id is read from properties", func(t *testing.T) {
		// Synthetic: no target showed this.
		r, err := aiGatewayToMql(cacheIDTestRuntime(), &web.AIGateway{
			ID:         to.Ptr(id),
			Properties: &web.AIGatewayProperties{AIGatewayID: to.Ptr("gw-0001")},
		})
		require.NoError(t, err)
		assert.Equal(t, "gw-0001", r.AiGatewayId.Data)
	})
}

func TestAiGatewaysFailure(t *testing.T) {
	notSupported := func() error {
		return armError(http.StatusBadRequest, `{"error":{"code":"ResourceTypeNotSupported","message":"The resource type is not supported"}}`)
	}
	forbidden := func() error {
		return armError(http.StatusForbidden, `{"error":{"code":"AuthorizationFailed","message":"does not have authorization"}}`)
	}

	t.Run("without structured errors an unavailable type is an empty list", func(t *testing.T) {
		setStructuredErrors(t, false)
		res, err := aiGatewaysFailure(armError(http.StatusNotFound, `{"error":{"code":"NotFound","message":"x"}}`))
		require.NoError(t, err)
		assert.Equal(t, []any{}, res)
	})
	t.Run("with structured errors an unavailable type is NotApplicable", func(t *testing.T) {
		setStructuredErrors(t, true)
		_, err := aiGatewaysFailure(notSupported())
		assert.True(t, errors.Is(err, llx.ErrNotApplicable))
	})
	t.Run("a refusal is never an empty list", func(t *testing.T) {
		setStructuredErrors(t, false)
		res, err := aiGatewaysFailure(forbidden())
		require.Error(t, err)
		assert.Nil(t, res)
	})
	t.Run("with structured errors a refusal is Forbidden", func(t *testing.T) {
		setStructuredErrors(t, true)
		_, err := aiGatewaysFailure(forbidden())
		assert.True(t, errors.Is(err, llx.ErrForbidden))
	})
}
