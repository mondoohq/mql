// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package provider

import (
	"io"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/providers-sdk/v1/inventory"
	"go.mondoo.com/mql/providers/flyio/connection"
)

// Synthetic: two users scan their own `personal` organization. The platform
// ids differ because they are keyed on the organization id, not the slug.
func TestDetectKeysPlatformIDOnOrganizationID(t *testing.T) {
	detectFor := func(orgID string) *inventory.Asset {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_, _ = io.WriteString(w, `{"data":{"organization":{"id":"`+orgID+`","slug":"personal","name":"x","type":"PERSONAL"}}}`)
		}))
		t.Cleanup(srv.Close)
		asset := &inventory.Asset{}
		conn := connection.NewTestConnection(1, asset, "token", connection.DefaultOrg, srv.URL, srv.Client())
		require.NoError(t, (&Service{}).detect(asset, conn))
		return asset
	}

	a := detectFor("org_a")
	b := detectFor("org_b")
	assert.Equal(t, []string{"//platformid.api.mondoo.app/runtime/flyio/organization/org_a"}, a.PlatformIds)
	assert.NotEqual(t, a.PlatformIds, b.PlatformIds)
	assert.Equal(t, "Fly.io organization personal", a.Name)
	assert.Equal(t, connection.PlatformOrganization, a.Platform.Name)
}

// Synthetic: an organization the token cannot see fails detection instead of
// creating an asset keyed on the slug.
func TestDetectFailsWhenOrganizationIsMissing(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, `{"data":{"organization":null}}`)
	}))
	defer srv.Close()
	asset := &inventory.Asset{}
	conn := connection.NewTestConnection(1, asset, "token", "acme", srv.URL, srv.Client())
	assert.Error(t, (&Service{}).detect(asset, conn))
	assert.Empty(t, asset.PlatformIds)
}
