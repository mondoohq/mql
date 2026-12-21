// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"maps"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/providers-sdk/v1/inventory"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/hetzner/connection"
)

func TestChildConfig(t *testing.T) {
	// Regression: an inventory-file or env-token asset can arrive with a nil
	// Options map. Config.Clone leaves it nil, so writing the discriminating
	// option must not panic on a nil-map assignment.
	t.Run("nil Options does not panic", func(t *testing.T) {
		conf := &inventory.Config{Type: "hetzner", Options: nil}
		var cfg *inventory.Config
		require.NotPanics(t, func() {
			cfg = childConfig(conf, 1, connection.OptionFirewall, "42")
		})
		require.NotNil(t, cfg.Options)
		assert.Equal(t, "42", cfg.Options[connection.OptionFirewall])
	})

	t.Run("existing Options are preserved", func(t *testing.T) {
		conf := &inventory.Config{
			Type:    "hetzner",
			Options: map[string]string{connection.OPTION_ENDPOINT: "https://example.test"},
		}
		cfg := childConfig(conf, 1, connection.OptionLoadBalancer, "7")
		assert.Equal(t, "https://example.test", cfg.Options[connection.OPTION_ENDPOINT])
		assert.Equal(t, "7", cfg.Options[connection.OptionLoadBalancer])
		// The clone must not mutate the source config's Options.
		assert.NotContains(t, conf.Options, connection.OptionLoadBalancer)
	})
}

// Synthetic: the target lists a user can pass to --discover.
func TestResolveDiscoveryTargets(t *testing.T) {
	auto := []string{
		connection.DiscoveryFirewalls,
		connection.DiscoveryLoadBalancers,
		connection.DiscoveryStorageBoxes,
	}
	assert.ElementsMatch(t, auto, resolveDiscoveryTargets([]string{connection.DiscoveryAuto}))
	assert.NotContains(t, resolveDiscoveryTargets([]string{connection.DiscoveryAuto}), connection.DiscoveryServers)
	assert.ElementsMatch(t, append([]string{connection.DiscoveryServers}, auto...),
		resolveDiscoveryTargets([]string{connection.DiscoveryAll}))
	assert.ElementsMatch(t, append([]string{connection.DiscoveryServers}, auto...),
		resolveDiscoveryTargets([]string{connection.DiscoveryAuto, connection.DiscoveryServers}))
	assert.Equal(t,
		[]string{connection.DiscoveryStorageBoxes},
		resolveDiscoveryTargets([]string{connection.DiscoveryStorageBoxes}))
	assert.Equal(t,
		[]string{connection.DiscoveryFirewalls},
		resolveDiscoveryTargets([]string{connection.DiscoveryFirewalls, connection.DiscoveryFirewalls}))
}

// discoveryRuntime connects to a test server as a project asset that asks for
// the given discovery targets, with extra connection options standing in for
// --filters.
func discoveryRuntime(t *testing.T, targets []string, extra map[string]string, h http.HandlerFunc) (*plugin.Runtime, *connection.HetznerConnection) {
	t.Helper()
	srv := httptest.NewServer(h)
	t.Cleanup(srv.Close)

	opts := map[string]string{
		connection.OPTION_TOKEN:    "test-token",
		connection.OPTION_ENDPOINT: srv.URL,
	}
	maps.Copy(opts, extra)
	conf := &inventory.Config{
		Type:     "hetzner",
		Options:  opts,
		Discover: &inventory.Discovery{Targets: targets},
	}
	asset := &inventory.Asset{Connections: []*inventory.Config{conf}}
	c, err := connection.NewHetznerConnection(1, asset, conf)
	require.NoError(t, err)
	return plugin.NewRuntime(c, nil, false, CreateResource, NewResource, GetData, SetData, nil), c
}

// Synthetic: minimal list answers in the Hetzner Cloud API's JSON shape. The
// test server ignores label_selector, the way a list served from the shared
// project list would, so every item comes back and the item check decides.
var discoveryAPI = map[string]string{
	"/servers": `{"servers":[` +
		`{"id":1,"name":"web-1","status":"running","public_net":{},"private_net":[],"labels":{"env":"prod"},"location":{"name":"fsn1"}},` +
		`{"id":2,"name":"web-2","status":"running","public_net":{},"private_net":[],"labels":{"env":"prod"},"location":{"name":"nbg1"}},` +
		`{"id":3,"name":"dev-1","status":"running","public_net":{},"private_net":[],"labels":{"env":"dev"},"location":{"name":"fsn1"}}` +
		`],"meta":{"pagination":{"page":1,"per_page":50,"next_page":null}}}`,
	"/firewalls": `{"firewalls":[` +
		`{"id":10,"name":"edge","rules":[],"applied_to":[],"labels":{"env":"prod"}},` +
		`{"id":11,"name":"scratch","rules":[],"applied_to":[],"labels":{}}` +
		`],"meta":{"pagination":{"page":1,"per_page":50,"next_page":null}}}`,
	"/load_balancers": `{"load_balancers":[` +
		`{"id":20,"name":"front","public_net":{"enabled":true},"private_net":[],"algorithm":{"type":"round_robin"},"services":[],"targets":[],"protection":{"delete":false},"labels":{"env":"prod"},"location":{"name":"nbg1"}}` +
		`],"meta":{"pagination":{"page":1,"per_page":50,"next_page":null}}}`,
}

func serveDiscoveryAPI(t *testing.T, selectors map[string]string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		body, ok := discoveryAPI[r.URL.Path]
		if !ok {
			t.Errorf("unexpected request %s", r.URL.Path)
			w.WriteHeader(http.StatusNotFound)
			return
		}
		selectors[r.URL.Path] = r.URL.Query().Get("label_selector")
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(body))
	}
}

func assetsByName(inv *inventory.Inventory) map[string]*inventory.Asset {
	out := map[string]*inventory.Asset{}
	for _, a := range inv.Spec.Assets {
		out[a.Name] = a
	}
	return out
}

// Storage Boxes are served from a different API host than the endpoint
// option overrides, so these tests leave that target out.
func TestDiscoverServers(t *testing.T) {
	selectors := map[string]string{}
	runtime, c := discoveryRuntime(t, []string{connection.DiscoveryServers}, nil, serveDiscoveryAPI(t, selectors))

	inv, err := Discover(runtime)
	require.NoError(t, err)
	assets := assetsByName(inv)
	require.Len(t, assets, 3)

	web := assets["web-1"]
	require.NotNil(t, web)
	assert.Equal(t, "hetzner-server", web.Platform.Name)
	assert.Equal(t, []string{"cloud", "hetzner", "server"}, web.Platform.TechnologyUrlSegments)
	assert.Equal(t, []string{c.Identifier() + "/server/1"}, web.PlatformIds)
	require.Len(t, web.Connections, 1)
	assert.Equal(t, "1", web.Connections[0].Options[connection.OptionServer])
	assert.Equal(t, uint32(1), web.Connections[0].ParentConnectionId)
	assert.Empty(t, web.Connections[0].Discover.GetTargets(), "a child asset must not discover again")

	assert.Equal(t, map[string]string{"/servers": ""}, selectors, "no filter, no selector")
}

func TestDiscoverAppliesFilters(t *testing.T) {
	selectors := map[string]string{}
	runtime, _ := discoveryRuntime(t,
		[]string{connection.DiscoveryServers, connection.DiscoveryFirewalls, connection.DiscoveryLoadBalancers},
		map[string]string{"label:env": "prod", "exclude:locations": "nbg1"},
		serveDiscoveryAPI(t, selectors))

	inv, err := Discover(runtime)
	require.NoError(t, err)

	names := []string{}
	for _, a := range inv.Spec.Assets {
		names = append(names, a.Name)
	}
	// web-2 and front are in the excluded location, dev-1 and scratch lack the
	// label. The firewall has no location, so the location filter keeps it.
	assert.ElementsMatch(t, []string{"web-1", "edge"}, names)

	assert.Equal(t, map[string]string{
		"/servers":        "env==prod",
		"/firewalls":      "env==prod",
		"/load_balancers": "env==prod",
	}, selectors)
}

// The MQL list returns what discovery returned for the same filters.
func TestServersListAppliesFilters(t *testing.T) {
	selectors := map[string]string{}
	runtime, _ := discoveryRuntime(t, nil,
		map[string]string{"locations": "fsn1"},
		serveDiscoveryAPI(t, selectors))

	h, err := hetznerNamespace(runtime)
	require.NoError(t, err)
	list, err := h.servers()
	require.NoError(t, err)

	names := []string{}
	for _, s := range list {
		names = append(names, s.(*mqlHetznerServer).Name.Data)
	}
	assert.ElementsMatch(t, []string{"web-1", "dev-1"}, names)
	assert.Equal(t, map[string]string{"/servers": ""}, selectors, "a location filter needs no selector")
}

// A plain scan discovers no servers. Storage Boxes are part of auto but are
// served from another API host than the endpoint option overrides, so the
// run here covers the rest of what auto resolves to.
func TestDiscoverAutoSkipsServers(t *testing.T) {
	targets := []string{}
	for _, tgt := range resolveDiscoveryTargets([]string{connection.DiscoveryAuto}) {
		if tgt != connection.DiscoveryStorageBoxes {
			targets = append(targets, tgt)
		}
	}
	selectors := map[string]string{}
	runtime, _ := discoveryRuntime(t, targets, nil, serveDiscoveryAPI(t, selectors))

	inv, err := Discover(runtime)
	require.NoError(t, err)
	require.NotEmpty(t, inv.Spec.Assets)
	for _, a := range inv.Spec.Assets {
		assert.NotEqual(t, "hetzner-server", a.Platform.Name, a.Name)
	}
	assert.NotContains(t, selectors, "/servers", "auto must not list servers")
	assert.Contains(t, selectors, "/firewalls")
	assert.Contains(t, selectors, "/load_balancers")
}

// Discovery and hetzner.firewalls share one unfiltered firewall list.
func TestFirewallsListedOnce(t *testing.T) {
	selectors := map[string]string{}
	calls := 0
	serve := serveDiscoveryAPI(t, selectors)
	runtime, _ := discoveryRuntime(t, []string{connection.DiscoveryFirewalls}, nil, func(w http.ResponseWriter, r *http.Request) {
		calls++
		serve(w, r)
	})

	inv, err := Discover(runtime)
	require.NoError(t, err)
	require.Len(t, inv.Spec.Assets, 2)

	h, err := hetznerNamespace(runtime)
	require.NoError(t, err)
	list, err := h.firewalls()
	require.NoError(t, err)
	assert.Len(t, list, 2)
	assert.Equal(t, 1, calls)
}
