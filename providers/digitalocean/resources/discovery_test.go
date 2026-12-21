// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/providers-sdk/v1/inventory"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/digitalocean/connection"
	"go.mondoo.com/mql/utils/syncx"
)

func TestResolveDiscoveryTargets(t *testing.T) {
	for _, alias := range []string{connection.DiscoveryAuto, connection.DiscoveryAll} {
		got := resolveDiscoveryTargets([]string{alias})
		assert.Contains(t, got, connection.DiscoveryApps, alias)
		assert.Contains(t, got, connection.DiscoveryFunctions, alias)
	}
	assert.NotContains(t, resolveDiscoveryTargets([]string{connection.DiscoveryAuto}), connection.DiscoveryMicroDroplets)
	assert.Contains(t, resolveDiscoveryTargets([]string{connection.DiscoveryAll}), connection.DiscoveryMicroDroplets)
	assert.Equal(t, []string{connection.DiscoveryApps}, resolveDiscoveryTargets([]string{connection.DiscoveryApps}))
	assert.Equal(t, []string{connection.DiscoveryMicroDroplets}, resolveDiscoveryTargets([]string{connection.DiscoveryMicroDroplets}))

	withMicro := resolveDiscoveryTargets([]string{connection.DiscoveryAuto, connection.DiscoveryMicroDroplets})
	assert.Contains(t, withMicro, connection.DiscoveryMicroDroplets)
	assert.Contains(t, withMicro, connection.DiscoveryDatabases)
	assert.NotContains(t, withMicro, connection.DiscoveryAuto)
}

// discoveryRuntime points a connection with the given discovery targets at a
// server that answers every listing empty, except the MicroVM listing, which
// holds one instance.
func discoveryRuntime(t *testing.T, targets ...string) *plugin.Runtime {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.URL.Path == "/v2/microvms" {
			_, _ = w.Write([]byte(`{"microvms":[{"id":"md-1","name":"web","region":"nyc1"}],"links":{},"meta":{"total":1}}`))
			return
		}
		_, _ = w.Write([]byte(`{}`))
	}))
	t.Cleanup(srv.Close)

	t.Setenv("DIGITALOCEAN_TOKEN", "test-token")
	t.Setenv("DIGITALOCEAN_SPACES_KEY", "")
	t.Setenv("DIGITALOCEAN_SPACES_SECRET", "")
	conf := &inventory.Config{Options: map[string]string{}, Discover: &inventory.Discovery{Targets: targets}}
	conn, err := connection.NewDigitaloceanConnection(0, &inventory.Asset{Connections: []*inventory.Config{conf}}, conf)
	require.NoError(t, err)
	base, err := url.Parse(srv.URL + "/")
	require.NoError(t, err)
	conn.Client().BaseURL = base
	return &plugin.Runtime{Connection: conn, Resources: &syncx.Map[plugin.Resource]{}}
}

func discoveredPlatforms(t *testing.T, targets ...string) []string {
	t.Helper()
	inv, err := Discover(discoveryRuntime(t, targets...))
	require.NoError(t, err)
	names := []string{}
	for _, a := range inv.Spec.Assets {
		names = append(names, a.Platform.Name)
	}
	return names
}

// Synthetic: one MicroDroplet in the account; every other listing is empty.
func TestDiscoverMicroDroplets(t *testing.T) {
	assert.Empty(t, discoveredPlatforms(t, connection.DiscoveryAuto), "auto leaves MicroDroplets on the account asset")
	assert.Equal(t, []string{"digitalocean-micro-droplet"}, discoveredPlatforms(t, connection.DiscoveryAll))
	assert.Equal(t, []string{"digitalocean-micro-droplet"}, discoveredPlatforms(t, connection.DiscoveryMicroDroplets))

	inv, err := Discover(discoveryRuntime(t, connection.DiscoveryMicroDroplets))
	require.NoError(t, err)
	require.Len(t, inv.Spec.Assets, 1)
	a := inv.Spec.Assets[0]
	assert.Equal(t, "web", a.Name)
	assert.Equal(t, "md-1", a.Connections[0].Options[connection.OptionMicroDroplet])
}
