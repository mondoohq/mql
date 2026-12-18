// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"fmt"
	"net"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
)

// Synthetic: single prefixes on either side of the /7 and /11 thresholds,
// private and reserved space, and non-canonical spellings; no target showed these.
func TestSourcesAdmitInternetSinglePrefix(t *testing.T) {
	tests := []struct {
		cidr string
		want bool
	}{
		{"0.0.0.0/0", true},
		{"0.0.0.0/1", true},
		{"128.0.0.0/1", true},
		{"0.0.0.0/7", true},
		{"10.0.0.0/8", false},
		{"11.0.0.0/8", false},
		{"203.0.113.7/32", false},
		{"224.0.0.0/3", false},
		{"::/0", true},
		{"2000::/3", true},
		{"2a00::/8", true},
		{"2a00::/12", false},
		{"fc00::/7", false},
		{"10.0.0.1/0", true},
		{"2A01:4F8::/8", true},
	}
	for _, tt := range tests {
		t.Run(tt.cidr, func(t *testing.T) {
			_, n, err := net.ParseCIDR(tt.cidr)
			require.NoError(t, err)
			assert.Equal(t, tt.want, sourcesAdmitInternet([]net.IPNet{*n}))
		})
	}
}

// Synthetic: unions of narrow ranges that together do or do not open a family.
func TestCidrsAdmitInternetUnion(t *testing.T) {
	slash8s := func(first, last, step int) []string {
		out := []string{}
		for i := first; i <= last; i += step {
			out = append(out, fmt.Sprintf("%d.0.0.0/8", i))
		}
		return out
	}
	tests := []struct {
		name  string
		cidrs []string
		want  bool
	}{
		{"empty list admits nobody", nil, false},
		{"two halves of ipv4", []string{"0.0.0.0/1", "128.0.0.0/1"}, true},
		{"256 /8s", slash8s(0, 255, 1), true},
		{"odd /8s covering half the routable space", slash8s(1, 223, 2), true},
		{"odd /8s one short of half", slash8s(1, 221, 2), false},
		{"two /8s forming an aligned /7", []string{"2.0.0.0/8", "3.0.0.0/8"}, true},
		{"two /8s straddling a /7 boundary", []string{"1.0.0.0/8", "2.0.0.0/8"}, false},
		{"private ranges", []string{"10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"}, false},
		{"malformed entries are ignored", []string{"not-a-cidr", "300.0.0.0/8", "198.51.100.0/24"}, false},
		{"malformed entry next to an open one", []string{"garbage", " 0.0.0.0/0 "}, true},
		{"bare address without a mask is ignored", []string{"0.0.0.0"}, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.Equal(t, tt.want, cidrsAdmitInternet(tt.cidrs))
		})
	}
}

// Synthetic: protocol and port matching between a security group rule and an
// NLB service.
func TestRuleCoversPort(t *testing.T) {
	assert.True(t, ruleCoversPort("all", 0, 0, "tcp", 443))
	assert.True(t, ruleCoversPort("tcp", 443, 443, "tcp", 443))
	assert.True(t, ruleCoversPort("TCP", 1, 65535, "tcp", 8080))
	assert.False(t, ruleCoversPort("tcp", 22, 22, "tcp", 443))
	assert.False(t, ruleCoversPort("udp", 443, 443, "tcp", 443))
	assert.False(t, ruleCoversPort("icmp", 0, 0, "tcp", 443))
	assert.True(t, ruleCoversPort("udp", 500, 600, "udp", 600))
	assert.False(t, ruleCoversPort("udp", 500, 600, "udp", 601))
}

// Synthetic: DBaaS component route combinations.
func TestRoutesArePublic(t *testing.T) {
	tests := []struct {
		name        string
		routes      []string
		public      bool
		knownAnswer bool
	}{
		{"no components", nil, false, false},
		{"dynamic", []string{"dynamic"}, true, true},
		{"public", []string{"private", "public"}, true, true},
		{"private only", []string{"private", "privatelink"}, false, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			public, known := routesArePublic(tt.routes)
			assert.Equal(t, tt.public, public)
			assert.Equal(t, tt.knownAnswer, known)
		})
	}
}

func TestSecurityGroupRuleOpenToInternetByNetwork(t *testing.T) {
	rule := func(direction, network string) *mqlExoscaleSecurityGroupRule {
		r := &mqlExoscaleSecurityGroupRule{}
		r.Direction = plugin.TValue[string]{Data: direction, State: plugin.StateIsSet}
		r.Network = plugin.TValue[string]{Data: network, State: plugin.StateIsSet}
		return r
	}
	for _, tt := range []struct {
		direction, network string
		want               bool
	}{
		{"ingress", "0.0.0.0/0", true},
		{"ingress", "::/0", true},
		{"ingress", "203.0.113.0/24", false},
		{"egress", "0.0.0.0/0", false},
	} {
		got, err := rule(tt.direction, tt.network).openToInternet()
		require.NoError(t, err)
		assert.Equal(t, tt.want, got, "%s %s", tt.direction, tt.network)
	}
}

func TestSksClusterInternetReachable(t *testing.T) {
	cluster := func(endpoint string, allowed []any, null bool) *mqlExoscaleSksCluster {
		c := &mqlExoscaleSksCluster{}
		c.Endpoint = plugin.TValue[string]{Data: endpoint, State: plugin.StateIsSet}
		c.AllowedNetworks = plugin.TValue[[]any]{Data: allowed, State: plugin.StateIsSet}
		if null {
			c.AllowedNetworks.State |= plugin.StateIsNull
		}
		return c
	}

	// Synthetic: the default allow-list of a new cluster.
	got, err := cluster("https://example.sks-ch-gva-2.exo.io:443", []any{"0.0.0.0/0"}, false).internetReachable()
	require.NoError(t, err)
	assert.True(t, got)

	// Synthetic: an empty allow-list blocks every client.
	c := cluster("https://example.sks-ch-gva-2.exo.io:443", []any{}, false)
	got, err = c.internetReachable()
	require.NoError(t, err)
	assert.False(t, got)
	assert.False(t, c.InternetReachable.IsNull())

	// Synthetic: no allow-list reported is unknown, not closed.
	c = cluster("https://example.sks-ch-gva-2.exo.io:443", nil, true)
	_, err = c.internetReachable()
	require.NoError(t, err)
	assert.True(t, c.InternetReachable.IsNull())

	// Synthetic: no endpoint yet.
	got, err = cluster("", []any{"0.0.0.0/0"}, false).internetReachable()
	require.NoError(t, err)
	assert.False(t, got)
}

func TestDbaasInternetReachable(t *testing.T) {
	service := func(filter []string, routes []string) *mqlExoscaleDbaasService {
		r := &mqlExoscaleDbaasService{}
		r.detailDone = true
		r.applyDetail(&dbaasDetail{ipFilter: filter, routes: routes})
		return r
	}

	// Synthetic: open filter on the default dynamic route.
	r := service([]string{"0.0.0.0/0"}, []string{"dynamic"})
	got, err := r.internetReachable()
	require.NoError(t, err)
	assert.True(t, got)
	public, err := r.publicNetworkAccess()
	require.NoError(t, err)
	assert.True(t, public)

	// Synthetic: an empty filter allows nobody.
	got, err = service(nil, []string{"dynamic"}).internetReachable()
	require.NoError(t, err)
	assert.False(t, got)

	// Synthetic: open filter, but only private routes.
	got, err = service([]string{"0.0.0.0/0"}, []string{"private"}).internetReachable()
	require.NoError(t, err)
	assert.False(t, got)

	// Synthetic: open filter with no components reported is unknown.
	r = service([]string{"0.0.0.0/0"}, nil)
	_, err = r.internetReachable()
	require.NoError(t, err)
	assert.True(t, r.InternetReachable.IsNull())
	_, err = r.publicNetworkAccess()
	require.NoError(t, err)
	assert.True(t, r.PublicNetworkAccess.IsNull())

	// Synthetic: an unknown engine leaves ipFilter null, so reachability is null.
	r = &mqlExoscaleDbaasService{}
	r.detailDone = true
	r.applyDetail(nil)
	_, err = r.internetReachable()
	require.NoError(t, err)
	assert.True(t, r.InternetReachable.IsNull())
}

// Synthetic: the same group reached through a pool and a backend instance.
func TestUniqueSecurityGroups(t *testing.T) {
	sg := func(id string) *mqlExoscaleSecurityGroup {
		g := &mqlExoscaleSecurityGroup{}
		g.Id = plugin.TValue[string]{Data: id, State: plugin.StateIsSet}
		return g
	}
	a, b, c := sg("a"), sg("b"), sg("c")
	got := uniqueSecurityGroups([]any{a, b}, []any{b, c}, nil)
	assert.Equal(t, []any{a, b, c}, got)
	assert.Equal(t, []any{}, uniqueSecurityGroups())
}
