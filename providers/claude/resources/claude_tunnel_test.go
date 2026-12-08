// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"context"
	"net/http"
	"testing"
	"time"

	"github.com/anthropics/anthropic-sdk-go/v2"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestTunnelArgs(t *testing.T) {
	// Synthetic: shaped like the tunnel object in the Tunnels API reference.
	tn := decodeAPI[anthropic.BetaTunnel](t, `{
		"id": "tnl_01", "type": "tunnel", "display_name": null,
		"domain": "abc123.tunnels.example.com",
		"created_at": "2026-10-01T00:00:00Z", "archived_at": null
	}`)
	args := tunnelArgs(tn)
	assert.Equal(t, "tnl_01", args["id"].Value)
	assert.Nil(t, args["displayName"].Value)
	assert.Equal(t, "abc123.tunnels.example.com", args["domain"].Value)
	assert.Nil(t, args["archivedAt"].Value)
	_, hasToken := args["token"]
	assert.False(t, hasToken)
}

func TestTunnelCertificateArgs(t *testing.T) {
	// Synthetic: a certificate without expiry, then an archived one.
	c := decodeAPI[anthropic.BetaTunnelCertificate](t, `{
		"id": "tcrt_01", "tunnel_id": "tnl_01", "fingerprint": "ab12",
		"expires_at": null, "created_at": "2026-10-01T00:00:00Z", "archived_at": null
	}`)
	args := tunnelCertificateArgs(c)
	assert.Equal(t, "tnl_01/tcrt_01", args["__id"].Value)
	assert.Equal(t, "tcrt_01", args["id"].Value)
	assert.Equal(t, "ab12", args["fingerprint"].Value)
	assert.Nil(t, args["expiresAt"].Value)
	assert.Nil(t, args["archivedAt"].Value)

	archived := decodeAPI[anthropic.BetaTunnelCertificate](t, `{
		"id": "tcrt_02", "fingerprint": "cd34",
		"expires_at": "2027-01-01T00:00:00Z", "archived_at": "2026-11-01T00:00:00Z"
	}`)
	args = tunnelCertificateArgs(archived)
	assert.Equal(t, time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC), args["expiresAt"].Value.(*time.Time).UTC())
	assert.Equal(t, time.Date(2026, 11, 1, 0, 0, 0, 0, time.UTC), args["archivedAt"].Value.(*time.Time).UTC())
}

func TestTunnelListIncludesArchived(t *testing.T) {
	// Synthetic: the request must ask for archived tunnels.
	client := testAdminClient(t, func(w http.ResponseWriter, r *http.Request) {
		assert.Equal(t, "/v1/tunnels", r.URL.Path)
		assert.Equal(t, "true", r.URL.Query().Get("include_archived"))
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"data":[{"id":"tnl_01"}],"next_page":null}`))
	})
	got, err := collectCursorPages(client.Beta.Tunnels.List(context.Background(),
		anthropic.BetaTunnelListParams{Limit: anthropic.Int(100), IncludeArchived: anthropic.Bool(true)}))
	require.NoError(t, err)
	require.Len(t, got, 1)
}
