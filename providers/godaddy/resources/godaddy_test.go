// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/providers-sdk/v1/inventory"
	"go.mondoo.com/mql/providers-sdk/v1/vault"
	"go.mondoo.com/mql/providers/godaddy/connection"
)

func TestGetShopper(t *testing.T) {
	t.Run("reads the shopper with its customer id", func(t *testing.T) {
		var gotPath, gotIncludes string
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			gotPath = r.URL.Path
			gotIncludes = r.URL.Query().Get("includes")
			// Synthetic: from https://developer.godaddy.com/en/docs/api-users/errors ("403 on v2 endpoints" shopper example); no target showed this.
			_, _ = w.Write([]byte(`{"shopperId": "123456789","customerId": "1e8a4b2c-7f3d-4c91-b60e-2f5d8c9a1b34","email": "dev@example.com","nameFirst": "Ada","nameLast": "Lovelace","marketId": "en-US"}`))
		}))
		defer srv.Close()

		t.Setenv(connection.EnvToken, "")
		conn, err := connection.NewGodaddyConnection(1, &inventory.Asset{}, &inventory.Config{
			Credentials: []*vault.Credential{vault.NewPasswordCredential("k", "s")},
			Options:     map[string]string{connection.OptionBaseURL: srv.URL, connection.OptionShopperID: "123456789"},
		})
		require.NoError(t, err)

		s, err := getShopper(context.Background(), conn)
		require.NoError(t, err)
		require.NotNil(t, s)
		assert.Equal(t, "/v1/shoppers/123456789", gotPath)
		assert.Equal(t, "customerId", gotIncludes)
		assert.Equal(t, "123456789", s.ShopperID)
		assert.Equal(t, "1e8a4b2c-7f3d-4c91-b60e-2f5d8c9a1b34", s.CustomerID)
		assert.Equal(t, "en-US", s.MarketID)
	})

	t.Run("no shopper id configured is no shopper and no call", func(t *testing.T) {
		called := false
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			called = true
		}))
		defer srv.Close()

		t.Setenv(connection.EnvShopperID, "")
		s, err := getShopper(context.Background(), testConn(t, srv))
		require.NoError(t, err)
		assert.Nil(t, s)
		assert.False(t, called)
	})
}
