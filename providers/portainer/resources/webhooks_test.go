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

func TestWebhooks(t *testing.T) {
	// Synthetic: Portainer CE 2.45.6 answers a standard user's key with 200
	// and only the webhooks it may see, so no target showed a refusal here.
	t.Run("a refusal is Forbidden with structured errors on", func(t *testing.T) {
		setFeature(t, mql.StructuredErrors)
		res, err := testPortainer(t, "/webhooks", accessDenied).webhooks()
		assert.Nil(t, res)
		require.Error(t, err)
		assert.True(t, errors.Is(err, llx.ErrForbidden), "want Forbidden, got %v", err)
	})

	// Synthetic: as above.
	t.Run("a refusal stays the v13 null with structured errors off", func(t *testing.T) {
		setFeature(t, mql.ResourceContext)
		p := testPortainer(t, "/webhooks", accessDenied)
		res, err := p.webhooks()
		require.NoError(t, err)
		assert.Nil(t, res)
		assert.Equal(t, plugin.StateIsNull|plugin.StateIsSet, p.Webhooks.State)
	})

	// Measured: Portainer CE 2.45.6, 2026-12-20. An administrator's key reading
	// GET /api/webhooks after creating one service webhook, read with curl; the
	// token is replaced.
	t.Run("an administrator reads the webhooks", func(t *testing.T) {
		setFeature(t, mql.StructuredErrors)
		res, err := testPortainer(t, "/webhooks", respond(http.StatusOK,
			`[{"Id":1,"Token":"redacted","ResourceId":"cep-svc","EndpointId":1,"RegistryId":0,"Type":1}]`)).webhooks()
		require.NoError(t, err)
		require.Len(t, res, 1)
		hook := res[0].(*mqlPortainerWebhook)
		assert.Equal(t, int64(1), hook.Id.Data)
		assert.Equal(t, "cep-svc", hook.ResourceId.Data)
		assert.Equal(t, int64(1), hook.cacheEndpointId)
	})
}
