// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package provider

import (
	"context"
	"errors"
	"net"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"go.mondoo.com/mql/providers-sdk/v1/inventory"
	"go.mondoo.com/mql/providers/network/connection"
)

func detectTarget(t *testing.T, target string, options map[string]string) *inventory.Asset {
	t.Helper()
	host, port, scheme, path, err := parseTarget(target)
	require.NoError(t, err)
	conf := &inventory.Config{Type: HostConnectionType, Host: host, Port: int32(port), Runtime: scheme, Path: path, Options: options}
	asset := &inventory.Asset{Connections: []*inventory.Config{conf}}
	conn := connection.NewHostConnection(1, asset, conf)
	require.NoError(t, (&Service{}).detect(asset, conn))
	return asset
}

func TestDetectName(t *testing.T) {
	for _, target := range []string{"API.Example.com.", "https://api.example.com", "api.example.com:8443"} {
		t.Run(target, func(t *testing.T) {
			asset := detectTarget(t, target, nil)
			assert.Equal(t, "domain", asset.Platform.Name)
			assert.Equal(t, []string{"network"}, asset.Platform.Family)
			assert.Equal(t, "api.example.com", asset.Name)
			assert.Equal(t, "api.example.com", asset.Fqdn)
			assert.Equal(t, []string{"//platformid.api.mondoo.app/runtime/network/domain/api.example.com"}, asset.PlatformIds)
			require.Len(t, asset.RelatedAssets, 1)
			ns := asset.RelatedAssets[0]
			assert.Equal(t, "domain-namespace", ns.Platform.Name)
			assert.Equal(t, []string{"//platformid.api.mondoo.app/runtime/network/domain-namespace/example.com"}, ns.PlatformIds)
		})
	}
}

func TestDetectApexRelatesToItsNamespace(t *testing.T) {
	asset := detectTarget(t, "example.co.uk", nil)
	assert.Equal(t, "domain", asset.Platform.Name)
	require.Len(t, asset.RelatedAssets, 1)
	assert.Equal(t, "example.co.uk", asset.RelatedAssets[0].Name)
}

func TestDetectSingleLabelNameHasNoNamespace(t *testing.T) {
	asset := detectTarget(t, "localhost", nil)
	assert.Equal(t, "domain", asset.Platform.Name)
	assert.Empty(t, asset.RelatedAssets)
}

func TestDetectAddress(t *testing.T) {
	for target, want := range map[string]string{
		"203.0.113.7":                "203.0.113.7",
		"https://203.0.113.7:8443":   "203.0.113.7",
		"[2001:DB8::7]":              "2001:db8::7",
		"https://[2001:db8::7]:8443": "2001:db8::7",
	} {
		t.Run(target, func(t *testing.T) {
			asset := detectTarget(t, target, nil)
			assert.Equal(t, "host", asset.Platform.Name)
			assert.Equal(t, want, asset.Name)
			assert.Equal(t, []string{
				"//platformid.api.mondoo.app/runtime/network/ip/" + want,
				"//platformid.api.mondoo.app/runtime/network/host/" + want,
			}, asset.PlatformIds)
			assert.Empty(t, asset.RelatedAssets)
		})
	}
}

func TestDetectHostProbedForADomain(t *testing.T) {
	asset := detectTarget(t, "203.0.113.7", map[string]string{connection.OPTION_SERVER_NAME: "api.example.com"})
	assert.Equal(t, "host", asset.Platform.Name)
	assert.Equal(t, "203.0.113.7", asset.Name)
	assert.Empty(t, asset.Fqdn)
}

func TestDiscoverHosts(t *testing.T) {
	orig := lookupAddrs
	t.Cleanup(func() { lookupAddrs = orig })
	lookupAddrs = func(ctx context.Context, name string) ([]net.IPAddr, error) {
		assert.Equal(t, "api.example.com", name)
		return []net.IPAddr{
			{IP: net.ParseIP("203.0.113.9")},
			{IP: net.ParseIP("::ffff:203.0.113.7")},
			{IP: net.ParseIP("203.0.113.7")},
			{IP: net.ParseIP("2001:db8::7")},
		}, nil
	}

	domain := detectTarget(t, "https://api.example.com:8443", map[string]string{connection.OPTION_FOLLOW_REDIRECTS: "true"})
	conf := domain.Connections[0]
	hosts := discoverHosts(domain, conf, 7, resolveAddresses(context.Background(), conf.Host))

	require.Len(t, hosts, 3)
	var names []string
	for _, h := range hosts {
		names = append(names, h.Name)
		assert.Equal(t, "host", h.Platform.Name)
		require.Len(t, h.Connections, 1)
		c := h.Connections[0]
		assert.Equal(t, h.Name, c.Host, "the host dials its address")
		assert.Equal(t, "api.example.com", c.Options[connection.OPTION_SERVER_NAME])
		assert.Equal(t, "true", c.Options[connection.OPTION_FOLLOW_REDIRECTS])
		assert.Equal(t, int32(8443), c.Port)
		assert.Equal(t, "https", c.Runtime)
		assert.Equal(t, uint32(7), c.ParentConnectionId)
		require.Len(t, h.RelatedAssets, 1)
		assert.Equal(t, []string{"//platformid.api.mondoo.app/runtime/network/domain/api.example.com"}, h.RelatedAssets[0].PlatformIds)
	}
	assert.Equal(t, []string{"2001:db8::7", "203.0.113.7", "203.0.113.9"}, names)
	assert.Empty(t, conf.Options[connection.OPTION_SERVER_NAME], "the domain's own connection is not changed")

	// The domain relates to its namespace and to every host (resolves-to).
	var related []string
	for _, r := range domain.RelatedAssets {
		related = append(related, r.PlatformIds[0])
	}
	assert.Equal(t, []string{
		"//platformid.api.mondoo.app/runtime/network/domain-namespace/example.com",
		"//platformid.api.mondoo.app/runtime/network/ip/2001:db8::7",
		"//platformid.api.mondoo.app/runtime/network/ip/203.0.113.7",
		"//platformid.api.mondoo.app/runtime/network/ip/203.0.113.9",
	}, related)
}

func TestResolveFailureHasNoHosts(t *testing.T) {
	orig := lookupAddrs
	t.Cleanup(func() { lookupAddrs = orig })
	lookupAddrs = func(ctx context.Context, name string) ([]net.IPAddr, error) {
		return nil, errors.New("no such host")
	}
	assert.Empty(t, resolveAddresses(context.Background(), "nx.example.com"))
}

func TestDiscoversHosts(t *testing.T) {
	assert.True(t, discoversHosts(&inventory.Config{}))
	assert.True(t, discoversHosts(&inventory.Config{Discover: &inventory.Discovery{Targets: []string{"auto"}}}))
	assert.True(t, discoversHosts(&inventory.Config{Discover: &inventory.Discovery{Targets: []string{"hosts"}}}))
	assert.False(t, discoversHosts(&inventory.Config{Discover: &inventory.Discovery{Targets: []string{"none"}}}))
}
