// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/inventory"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers-sdk/v1/vault"
	"go.mondoo.com/mql/providers/vercel/connection"
	"go.mondoo.com/mql/utils/syncx"
)

type roundTripper func(*http.Request) (*http.Response, error)

func (f roundTripper) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

// newTestRuntime is a runtime whose connection gets its answers from handler. A
// nil handler fails the test on any request. It swaps the default transport, so
// tests that use it must not run in parallel.
func newTestRuntime(t *testing.T, handler http.HandlerFunc) *plugin.Runtime {
	t.Helper()
	previous := http.DefaultTransport
	t.Cleanup(func() { http.DefaultTransport = previous })
	http.DefaultTransport = roundTripper(func(r *http.Request) (*http.Response, error) {
		w := httptest.NewRecorder()
		if handler == nil {
			t.Errorf("unexpected request %s", r.URL.Path)
			w.WriteHeader(http.StatusInternalServerError)
		} else {
			handler(w, r)
		}
		return w.Result(), nil
	})
	conn, err := connection.NewVercelConnection(1, &inventory.Asset{}, &inventory.Config{
		Credentials: []*vault.Credential{{Type: vault.CredentialType_password, Secret: []byte("example")}},
	})
	require.NoError(t, err)
	return &plugin.Runtime{Connection: conn, Resources: &syncx.Map[plugin.Resource]{}}
}

// Synthetic: the status codes Vercel's API reference lists for the endpoint.
func TestFirewallConfiguredTellsRefusedFromMissing(t *testing.T) {
	project := func(t *testing.T, status int, body string) (*mqlVercelProject, *int) {
		reads := 0
		runtime := newTestRuntime(t, func(w http.ResponseWriter, r *http.Request) {
			reads++
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(status)
			_, _ = w.Write([]byte(body))
		})
		return projectOf(t, runtime, `{"id":"prj_1"}`), &reads
	}
	const refused = `{"error":{"code":"forbidden","message":"Not authorized"}}`

	t.Run("configured", func(t *testing.T) {
		p, reads := project(t, http.StatusOK, `{"firewallEnabled":true}`)
		assert.True(t, p.GetFirewallConfigured().Data)
		fw := p.GetFirewall()
		require.NoError(t, fw.Error)
		assert.True(t, fw.Data.Enabled.Data)
		assert.Equal(t, 1, *reads, "both fields share one request")
	})
	t.Run("no configuration", func(t *testing.T) {
		p, _ := project(t, http.StatusNotFound, `{"error":{"code":"not_found","message":"Not found"}}`)
		got := p.GetFirewallConfigured()
		require.NoError(t, got.Error)
		assert.False(t, got.IsNull())
		assert.False(t, got.Data)
		assert.True(t, p.GetFirewall().IsNull())
	})
	t.Run("refused", func(t *testing.T) {
		p, _ := project(t, http.StatusForbidden, refused)
		got := p.GetFirewallConfigured()
		require.NoError(t, got.Error)
		assert.True(t, got.IsNull())
		assert.True(t, p.GetFirewall().IsNull())
	})
	t.Run("refused with structured errors", func(t *testing.T) {
		plugin.ReadFeatures([]byte(mql.Features{byte(mql.StructuredErrors)}))
		// ReadFeatures ignores an empty slice, so reset to a set without the flag.
		t.Cleanup(func() { plugin.ReadFeatures(mql.Features{byte(mql.MassQueries)}) })
		p, _ := project(t, http.StatusForbidden, refused)
		assert.ErrorIs(t, p.GetFirewallConfigured().Error, llx.ErrForbidden)
		assert.ErrorIs(t, p.GetFirewall().Error, llx.ErrForbidden)
	})
}
