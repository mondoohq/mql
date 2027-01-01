// Copyright Mondoo, Inc. 2024, 2027
// SPDX-License-Identifier: BUSL-1.1

package frr

import (
	"bytes"
	"fmt"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func evpnRouteFor(routes []EVPNRoute, prefix string) *EVPNRoute {
	for i := range routes {
		if routes[i].Prefix == prefix {
			return &routes[i]
		}
	}
	return nil
}

func TestStreamEVPNRoutes(t *testing.T) {
	set, err := StreamEVPNRoutes(bytes.NewReader(readFixture(t, "show_bgp_l2vpn_evpn.json")), 0)
	require.NoError(t, err)

	// Captured from FRR 10.3.4: one RD section with a type 2 MAC route and a
	// type 3 inclusive multicast route.
	assert.Equal(t, int64(2), set.Total)
	assert.False(t, set.Truncated)
	assert.True(t, set.Known)
	require.Len(t, set.Routes, 2)

	mac := evpnRouteFor(set.Routes, "[2]:[0]:[48]:[3a:51:cc:ed:09:b8]")
	require.NotNil(t, mac)
	assert.Equal(t, "192.0.2.30:3", mac.RD)
	assert.Equal(t, int64(2), mac.RouteType)
	assert.Equal(t, "mac-ip", mac.RouteTypeName)
	assert.Equal(t, "3a:51:cc:ed:09:b8", mac.MACAddress)
	assert.Equal(t, "", mac.IP)
	assert.Equal(t, []string{"65100:4002"}, mac.RouteTargets)
	assert.True(t, mac.RouteTargetsReported)
	require.Len(t, mac.Paths, 1)
	p := mac.Paths[0]
	assert.True(t, p.BestPath)
	assert.Equal(t, "192.0.2.30", p.Nexthop)
	assert.Equal(t, int64(32768), p.Weight)
	// FRR prints (unspec) for the peer of a local EVPN path.
	assert.Equal(t, "", p.Peer)
	assert.Equal(t, []string{"ET:8", "RT:65100:4002"}, p.ExtendedCommunities)
	assert.Equal(t, []string{"65100:4002"}, p.RouteTargets)
	// The EVPN output does not report standard or large communities.
	assert.False(t, p.CommunitiesReported)
	assert.False(t, p.LargeCommunitiesReported)
	assert.True(t, p.ExtendedCommunitiesReported)
	assert.True(t, p.RouteTargetsReported)
	assert.Nil(t, p.Communities)

	mc := evpnRouteFor(set.Routes, "[3]:[0]:[32]:[192.0.2.30]")
	require.NotNil(t, mc)
	assert.Equal(t, int64(3), mc.RouteType)
	assert.Equal(t, "inclusive-multicast", mc.RouteTypeName)
	assert.Equal(t, "192.0.2.30", mc.IP)
	assert.Equal(t, []string{"65100:4002"}, mc.RouteTargets)
	require.Len(t, mc.Paths, 1)
	assert.Equal(t, "192.0.2.30", mc.Paths[0].Nexthop)
	assert.Equal(t, "", mc.Paths[0].Peer)
}

// TestStreamEVPNRoutes_TypePrefixes covers the bracketed prefix forms of the
// route types. A type 1 route carries an Ethernet segment identifier with
// colons, which must not be read as the VTEP IP.
func TestStreamEVPNRoutes_TypePrefixes(t *testing.T) {
	tests := []struct {
		name      string
		prefix    string
		routeType int64
		mac       string
		ip        string
		typeName  string
	}{
		{
			name:      "type 1 ethernet auto discovery",
			prefix:    "[1]:[0]:[00:11:22:33:44:55:66:77:88:99]:[32]:[192.0.2.40]:[0]",
			routeType: 1,
			ip:        "192.0.2.40",
			typeName:  "ethernet-auto-discovery",
		},
		{
			name:      "type 2 mac and ip",
			prefix:    "[2]:[0]:[48]:[aa:bb:cc:00:10:02]:[32]:[10.10.0.5]",
			routeType: 2,
			mac:       "aa:bb:cc:00:10:02",
			ip:        "10.10.0.5",
			typeName:  "mac-ip",
		},
		{
			name:      "type 3 ipv4",
			prefix:    "[3]:[0]:[32]:[192.0.2.31]",
			routeType: 3,
			ip:        "192.0.2.31",
			typeName:  "inclusive-multicast",
		},
		{
			name:      "type 5 prefix",
			prefix:    "[5]:[0]:[24]:[10.20.0.0]",
			routeType: 5,
			ip:        "10.20.0.0/24",
			typeName:  "ip-prefix",
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			route := EVPNRoute{Prefix: tc.prefix}
			fillEVPNPrefixParts(&route)
			assert.Equal(t, tc.routeType, route.RouteType)
			assert.Equal(t, tc.typeName, route.RouteTypeName)
			assert.Equal(t, tc.mac, route.MACAddress)
			assert.Equal(t, tc.ip, route.IP)
		})
	}
}

// TestStreamEVPNRoutes_NestedMultiplePaths covers the nested path arrays
// FRR wraps each path in for some EVPN commands, with more than one path.
func TestStreamEVPNRoutes_NestedMultiplePaths(t *testing.T) {
	src := `{"192.0.2.30:2":{"rd":"192.0.2.30:2",
		"[5]:[0]:[24]:[10.20.0.0]":{"prefix":"[5]:[0]:[24]:[10.20.0.0]","paths":[
			[{"valid":true,"nexthops":[{"ip":"192.0.2.30"}],"extendedCommunity":{"string":"RT:65100:4001 ET:8"}}],
			[{"valid":true,"nexthops":[{"ip":"192.0.2.31"}],"extendedCommunity":{"string":"RT:65100:5000 MM:0, sticky MAC"}}]
		]},"numPrefix":1}}`
	set, err := StreamEVPNRoutes(strings.NewReader(src), 0)
	require.NoError(t, err)
	require.Len(t, set.Routes, 1)
	route := set.Routes[0]
	assert.Equal(t, "10.20.0.0/24", route.IP)
	assert.Equal(t, []string{"65100:4001", "65100:5000"}, route.RouteTargets)
	require.Len(t, route.Paths, 2)
	assert.Equal(t, "192.0.2.30", route.Paths[0].Nexthop)
	assert.Equal(t, "192.0.2.31", route.Paths[1].Nexthop)
	assert.Equal(t, []string{"RT:65100:5000", "MM:0, sticky MAC"}, route.Paths[1].ExtendedCommunities)
	assert.False(t, set.Truncated)
}

// TestStreamEVPNRoutes_UnreadablePaths sets Truncated when the paths of a
// prefix cannot be read, so a policy does not see a clean empty result.
func TestStreamEVPNRoutes_UnreadablePaths(t *testing.T) {
	for _, paths := range []string{`"nope"`, `[["not an object"]]`, `[{"valid":true}, 7]`} {
		src := `{"192.0.2.30:2":{"rd":"192.0.2.30:2",` +
			`"[5]:[0]:[24]:[10.20.0.0]":{"prefix":"[5]:[0]:[24]:[10.20.0.0]","paths":` + paths + `}}}`
		set, err := StreamEVPNRoutes(strings.NewReader(src), 0)
		require.NoError(t, err)
		assert.True(t, set.Truncated, paths)
		assert.Equal(t, int64(1), set.Total, paths)
	}
}

// TestStreamEVPNRoutes_PerVNIShape covers `show bgp l2vpn evpn route vni <id>
// json`, which prints the prefixes at the top level instead of under a route
// distinguisher.
func TestStreamEVPNRoutes_PerVNIShape(t *testing.T) {
	set, err := StreamEVPNRoutes(bytes.NewReader(readFixture(t, "show_bgp_l2vpn_evpn_vni.json")), 0)
	require.NoError(t, err)

	assert.Equal(t, int64(1), set.Total)
	assert.True(t, set.Known)
	require.Len(t, set.Routes, 1)
	route := set.Routes[0]
	assert.Equal(t, "", route.RD)
	assert.Equal(t, int64(3), route.RouteType)
	assert.Equal(t, "inclusive-multicast", route.RouteTypeName)
	assert.Equal(t, "192.0.2.30", route.IP)
	assert.Equal(t, []string{"65100:4002"}, route.RouteTargets)
	// FRR 10.3.4 prints the per VNI paths as an array of arrays.
	require.Len(t, route.Paths, 1)
	assert.Equal(t, "192.0.2.30", route.Paths[0].Nexthop)
	assert.Equal(t, []string{"ET:8", "RT:65100:4002"}, route.Paths[0].ExtendedCommunities)
	assert.Equal(t, "", route.Paths[0].Peer)
}

// TestStreamEVPNRoutes_Bounded pins the bound of the EVPN table, which holds
// one entry per MAC and per prefix of every tenant.
func TestStreamEVPNRoutes_Bounded(t *testing.T) {
	var buf bytes.Buffer
	buf.WriteString(`{"192.0.2.30:2":{"rd":"192.0.2.30:2"`)
	const prefixes = 300
	for i := 0; i < prefixes; i++ {
		fmt.Fprintf(&buf, `,"[2]:[0]:[48]:[aa:bb:cc:00:%02x:%02x]":{"prefix":"[2]:[0]:[48]:[aa:bb:cc:00:%02x:%02x]",`+
			`"paths":[{"valid":true,"nexthops":[{"ip":"192.0.2.30"}],"extendedCommunity":{"string":"RT:65100:4001"}}]}`,
			i/256, i%256, i/256, i%256)
	}
	buf.WriteString(`,"numPrefix":300,"numPaths":300}}`)

	set, err := StreamEVPNRoutes(bytes.NewReader(buf.Bytes()), 25)
	require.NoError(t, err)
	assert.Len(t, set.Routes, 25)
	assert.True(t, set.Truncated)
	assert.Equal(t, int64(prefixes), set.Total)
}

func TestStreamEVPNRoutes_EmptyAndBroken(t *testing.T) {
	set, err := StreamEVPNRoutes(strings.NewReader("{}"), 0)
	require.NoError(t, err)
	assert.Equal(t, int64(0), set.Total)
	// A bare empty object is what FRR returns for an unknown VNI.
	assert.False(t, set.Known)

	// FRR stable/10.3 prints a leading comma on an empty EVPN table.
	set, err = StreamEVPNRoutes(strings.NewReader(`{,"numPrefix":0,"numPaths":0}`), 0)
	require.NoError(t, err)
	assert.Equal(t, int64(0), set.Total)
	assert.True(t, set.Known)

	// A known VNI without routes reports numPrefix and is not an error.
	set, err = StreamEVPNRoutes(strings.NewReader(`{"numPrefix":0,"numPaths":0}`), 0)
	require.NoError(t, err)
	assert.Equal(t, int64(0), set.Total)
	assert.True(t, set.Known)

	set, err = StreamEVPNRoutes(strings.NewReader(""), 0)
	require.NoError(t, err)
	assert.Equal(t, int64(0), set.Total)
	assert.False(t, set.Known)

	_, err = StreamEVPNRoutes(strings.NewReader(`["nope"]`), 0)
	require.Error(t, err)
}

func TestStreamPeerRoutes(t *testing.T) {
	set, err := StreamPeerRoutes(bytes.NewReader(readFixture(t, "show_bgp_neighbor_advertised.json")), 0)
	require.NoError(t, err)

	// Captured FRR 10.3.4 detail output: four advertised prefixes.
	assert.Equal(t, int64(4), set.Total)
	assert.False(t, set.Truncated)
	assert.True(t, set.Available)
	assert.Equal(t, int64(0), set.FilteredCount)
	require.Len(t, set.Routes, 4)

	routeFor := func(prefix string) *BGPRoute {
		for i := range set.Routes {
			if set.Routes[i].Prefix == prefix {
				return &set.Routes[i]
			}
		}
		return nil
	}

	local := routeFor("192.0.2.30/32")
	require.NotNil(t, local)
	assert.Equal(t, int64(32), local.PrefixLen)
	assert.True(t, local.BestPath)
	assert.Equal(t, "0.0.0.0", local.Nexthop)
	assert.Equal(t, "", local.Peer)
	assert.Equal(t, "", local.ASPath)
	assert.Equal(t, []string{"65100:200"}, local.Communities)
	assert.Equal(t, []string{"65100:1:2"}, local.LargeCommunities)
	assert.Equal(t, []string{"RT:65100:4001", "RT:65100:5000", "SoO:65100:99"}, local.ExtendedCommunities)
	assert.Equal(t, []string{"65100:4001", "65100:5000"}, local.RouteTargets)
	assert.True(t, local.CommunitiesReported)
	assert.True(t, local.LargeCommunitiesReported)
	assert.True(t, local.ExtendedCommunitiesReported)
	assert.True(t, local.RouteTargetsReported)

	learned := routeFor("10.200.0.0/16")
	require.NotNil(t, learned)
	assert.Equal(t, int64(16), learned.PrefixLen)
	assert.Equal(t, "65000", learned.ASPath)
	assert.Equal(t, "IGP", learned.Origin)
	assert.Equal(t, "172.30.0.3", learned.Peer)
	assert.Equal(t, "0.0.0.0", learned.Nexthop)
	assert.Equal(t, []string{"65100:200"}, learned.Communities)
	assert.Equal(t, []string{"65100:1:2"}, learned.LargeCommunities)
	assert.Equal(t, []string{"65100:4001", "65100:5000"}, learned.RouteTargets)
}

// TestStreamPeerRoutes_Received covers the receivedRoutes key, which is what
// the received-routes command prints.
func TestStreamPeerRoutes_Received(t *testing.T) {
	set, err := StreamPeerRoutes(bytes.NewReader(readFixture(t, "show_bgp_neighbor_received.json")), 0)
	require.NoError(t, err)
	assert.Equal(t, int64(4), set.Total)
	assert.True(t, set.Available)
	require.Len(t, set.Routes, 4)

	var local, learned *BGPRoute
	for i := range set.Routes {
		switch set.Routes[i].Prefix {
		case "10.200.0.0/16":
			local = &set.Routes[i]
		case "10.100.0.0/16":
			learned = &set.Routes[i]
		}
	}
	require.NotNil(t, local)
	// A local path has no peer. The detail form reports empty communities.
	assert.Equal(t, "", local.Peer)
	assert.Empty(t, local.Communities)
	assert.True(t, local.CommunitiesReported)
	require.NotNil(t, learned)
	assert.Equal(t, "172.30.0.2", learned.Peer)
	assert.Equal(t, []string{"65100:200"}, learned.Communities)
	assert.Equal(t, []string{"65100:1:2"}, learned.LargeCommunities)
	assert.Equal(t, []string{"65100:4001", "65100:5000"}, learned.RouteTargets)
}

func TestStreamPeerRoutes_Bounded(t *testing.T) {
	var buf bytes.Buffer
	buf.WriteString(`{"bgpTableVersion":1,"routes":{`)
	const prefixes = 200
	for i := 0; i < prefixes; i++ {
		if i > 0 {
			buf.WriteString(",")
		}
		fmt.Fprintf(&buf, `"10.%d.%d.0/24":[{"network":"10.%d.%d.0/24","prefixLen":24,"valid":true,`+
			`"nexthops":[{"ip":"192.0.2.1"}]}]`, i/256, i%256, i/256, i%256)
	}
	fmt.Fprintf(&buf, `},"totalPrefixCounter":%d,"filteredPrefixCounter":0}`, prefixes)

	set, err := StreamPeerRoutes(bytes.NewReader(buf.Bytes()), 15)
	require.NoError(t, err)
	assert.Len(t, set.Routes, 15)
	assert.True(t, set.Truncated)
	assert.Equal(t, int64(prefixes), set.Total)
	assert.Equal(t, int64(0), set.FilteredCount)
}

// TestStreamPeerRoutes_SinglePathObject covers the versions that print one
// path object per prefix instead of a list.
func TestStreamPeerRoutes_SinglePathObject(t *testing.T) {
	src := `{"routes":{"10.0.0.0/8":{"network":"10.0.0.0/8","valid":true,"path":"65000",
		"nexthops":[{"ip":"192.0.2.1"}],"community":"65100:1 65100:2"}}}`
	set, err := StreamPeerRoutes(strings.NewReader(src), 0)
	require.NoError(t, err)
	require.Len(t, set.Routes, 1)
	assert.Equal(t, "10.0.0.0/8", set.Routes[0].Prefix)
	assert.Equal(t, []string{"65100:1", "65100:2"}, set.Routes[0].Communities)
	// A command without the counter leaves it unknown rather than zero.
	assert.Equal(t, int64(-1), set.FilteredCount)
}

func TestStreamPeerRoutes_EmptyAndBroken(t *testing.T) {
	for _, src := range []string{
		`{"routes":{}}`,
		`{"advertisedRoutes":{}}`,
		`{"receivedRoutes":{}}`,
		`{"advertisedRoutes":{},"totalPrefixCounter":0,"filteredPrefixCounter":0}`,
	} {
		set, err := StreamPeerRoutes(strings.NewReader(src), 0)
		require.NoError(t, err, src)
		assert.Empty(t, set.Routes, src)
		assert.Equal(t, int64(0), set.Total, src)
		assert.True(t, set.Available, src)
	}

	set, err := StreamPeerRoutes(strings.NewReader(""), 0)
	require.NoError(t, err)
	assert.Empty(t, set.Routes)

	_, err = StreamPeerRoutes(strings.NewReader(`"nope"`), 0)
	require.Error(t, err)
}

// TestStreamPeerRoutes_L2VPNNestedShape covers the l2vpn peer route shape, in
// which FRR nests the prefixes under route distinguisher sections.
func TestStreamPeerRoutes_L2VPNNestedShape(t *testing.T) {
	set, err := StreamPeerRoutes(bytes.NewReader(readFixture(t, "show_bgp_neighbor_l2vpn_advertised.json")), 0)
	require.NoError(t, err)
	assert.Equal(t, int64(2), set.Total)
	assert.False(t, set.Truncated)
	require.Len(t, set.Routes, 2)

	var prefix5, prefix3 *BGPRoute
	for i := range set.Routes {
		switch set.Routes[i].Prefix {
		case "[5]:[0]:[24]:[10.20.0.0]":
			prefix5 = &set.Routes[i]
		case "[3]:[0]:[32]:[192.0.2.30]":
			prefix3 = &set.Routes[i]
		}
	}
	require.NotNil(t, prefix5)
	assert.Equal(t, int64(24), prefix5.PrefixLen)
	assert.Equal(t, "192.0.2.30", prefix5.Nexthop)
	assert.Equal(t, "65100", prefix5.ASPath)
	assert.Equal(t, "IGP", prefix5.Origin)
	assert.True(t, prefix5.BestPath)
	require.NotNil(t, prefix3)
	assert.Equal(t, int64(32), prefix3.PrefixLen)
	assert.Equal(t, "192.0.2.30", prefix3.Nexthop)

	// The non-detail l2vpn output prints no community fields.
	assert.False(t, prefix5.CommunitiesReported)
	assert.False(t, prefix5.LargeCommunitiesReported)
	assert.False(t, prefix5.ExtendedCommunitiesReported)
	assert.False(t, prefix5.RouteTargetsReported)

	bounded, err := StreamPeerRoutes(bytes.NewReader(readFixture(t, "show_bgp_neighbor_l2vpn_advertised.json")), 1)
	require.NoError(t, err)
	assert.Len(t, bounded.Routes, 1)
	assert.True(t, bounded.Truncated)
	assert.Equal(t, int64(2), bounded.Total)
}

// TestStreamPeerRoutes_NextHopGlobalAndUnreported covers IPv6 next hops and
// the non-detail form, where community attributes are not reported.
func TestStreamPeerRoutes_NextHopGlobalAndUnreported(t *testing.T) {
	src := `{"advertisedRoutes":{"2001:db8::/32":{"network":"2001:db8::/32","valid":true,"nextHopGlobal":"2001:db8::1"}}}`
	set, err := StreamPeerRoutes(strings.NewReader(src), 0)
	require.NoError(t, err)
	require.Len(t, set.Routes, 1)
	route := set.Routes[0]
	assert.Equal(t, "2001:db8::1", route.Nexthop)
	assert.Equal(t, int64(32), route.PrefixLen)
	assert.False(t, route.CommunitiesReported)
	assert.False(t, route.LargeCommunitiesReported)
	assert.False(t, route.ExtendedCommunitiesReported)
	assert.False(t, route.RouteTargetsReported)
}

// TestPeerRoutesWarning covers the JSON warning FRR prints for a declined
// query. Missing soft reconfiguration is available=false; an unknown neighbor
// is an error.
func TestPeerRoutesWarning(t *testing.T) {
	set, err := StreamPeerRoutes(bytes.NewReader(readFixture(t, "show_bgp_neighbor_received_refused.txt")), 0)
	require.NoError(t, err)
	assert.False(t, set.Available)
	assert.Empty(t, set.Routes)
	assert.Equal(t, int64(0), set.Total)

	set, err = StreamPeerRoutes(strings.NewReader(`{"warning":"Inbound soft reconfiguration not enabled"}`), 0)
	require.NoError(t, err)
	assert.False(t, set.Available)

	_, err = StreamPeerRoutes(strings.NewReader(`{"warning":"No such neighbor or address family"}`), 0)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "No such neighbor")

	_, err = StreamPeerRoutes(strings.NewReader("{\n{ \"warning\": \"No such neighbor or address family\" }\n}"), 0)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "No such neighbor")
}

func TestSplitExtendedCommunities(t *testing.T) {
	tests := []struct {
		name string
		in   string
		want []string
	}{
		{"default gateway", "Default Gateway", []string{"Default Gateway"}},
		{"sticky mac mobility", "MM:0, sticky MAC", []string{"MM:0, sticky MAC"}},
		{"mac mobility", "MM:3", []string{"MM:3"}},
		{"nd router flag", "ND:Router Flag", []string{"ND:Router Flag"}},
		{"nd proxy", "ND:Proxy", []string{"ND:Proxy"}},
		{"link bandwidth mbps", "LB:65100:1250000 (10.000 Mbps)", []string{"LB:65100:1250000 (10.000 Mbps)"}},
		{"link bandwidth bps", "LB:65100:125000 (800 bps)", []string{"LB:65100:125000 (800 bps)"}},
		{
			"mixed forms",
			"RT:65100:4001 ET:8 Rmac:aa:bb:cc:dd:ee:ff Default Gateway MM:0, sticky MAC ND:Router Flag LB:65100:125000 (1.000 Mbps) SoO:65100:99",
			[]string{
				"RT:65100:4001", "ET:8", "Rmac:aa:bb:cc:dd:ee:ff", "Default Gateway",
				"MM:0, sticky MAC", "ND:Router Flag", "LB:65100:125000 (1.000 Mbps)", "SoO:65100:99",
			},
		},
		{"empty", "", nil},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.want, splitExtendedCommunities(tc.in))
		})
	}
}

func TestConvertPathExtendedCommunitiesWithSpaces(t *testing.T) {
	route := convertPath(map[string]any{
		"extendedCommunity": map[string]any{
			"string": "RT:65100:4001 Default Gateway RT:65100:5000 MM:0, sticky MAC ND:Router Flag LB:65100:125000 (1.000 Mbps)",
		},
	})
	assert.Equal(t, []string{
		"RT:65100:4001", "Default Gateway", "RT:65100:5000", "MM:0, sticky MAC",
		"ND:Router Flag", "LB:65100:125000 (1.000 Mbps)",
	}, route.ExtendedCommunities)
	assert.Equal(t, []string{"65100:4001", "65100:5000"}, route.RouteTargets)
	assert.True(t, route.ExtendedCommunitiesReported)
	assert.True(t, route.RouteTargetsReported)
}

func TestConvertPathPeerUnspec(t *testing.T) {
	for _, path := range []map[string]any{
		{"peerId": "(unspec)"},
		{"peer": map[string]any{"peerId": "(unspec)"}},
		{"peer": map[string]any{"peerId": "0.0.0.0"}, "local": true},
		{"peer": map[string]any{"peerId": "0.0.0.0"}, "sourced": true},
	} {
		assert.Equal(t, "", pathPeer(path), "%v", path)
	}
	assert.Equal(t, "192.0.2.1", pathPeer(map[string]any{"peer": map[string]any{"peerId": "192.0.2.1"}}))
}

func TestEVPNRouteTypeName(t *testing.T) {
	assert.Equal(t, "ethernet-auto-discovery", evpnRouteTypeName(1))
	assert.Equal(t, "mac-ip", evpnRouteTypeName(2))
	assert.Equal(t, "inclusive-multicast", evpnRouteTypeName(3))
	assert.Equal(t, "ethernet-segment", evpnRouteTypeName(4))
	assert.Equal(t, "ip-prefix", evpnRouteTypeName(5))
	assert.Equal(t, "", evpnRouteTypeName(9))
}

func TestRouteTargetOf(t *testing.T) {
	rt, ok := routeTargetOf("RT:65100:5000")
	assert.True(t, ok)
	assert.Equal(t, "65100:5000", rt)

	_, ok = routeTargetOf("ET:8")
	assert.False(t, ok)
}

// TestStreamEVPNRoutes_RDAfterPrefixes covers a section that prints its route
// distinguisher after its prefixes. The prefixes still carry the right value.
func TestStreamEVPNRoutes_RDAfterPrefixes(t *testing.T) {
	src := `{"192.0.2.30:7":{
		"[2]:[0]:[48]:[aa:bb:cc:00:20:01]":{"prefix":"[2]:[0]:[48]:[aa:bb:cc:00:20:01]",
			"paths":[{"valid":true,"nexthops":[{"ip":"192.0.2.30"}]}]},
		"rd":"192.0.2.30:7","numPrefix":1}}`
	set, err := StreamEVPNRoutes(strings.NewReader(src), 0)
	require.NoError(t, err)
	require.Len(t, set.Routes, 1)
	assert.Equal(t, "192.0.2.30:7", set.Routes[0].RD)
}

// TestStreamEVPNRoutes_ScalarSection covers a top-level counter this code
// does not know, which must not stop the walk.
func TestStreamEVPNRoutes_ScalarSection(t *testing.T) {
	src := `{"unknownCounter":7,"unknownList":[1,2,3],"192.0.2.30:2":{"rd":"192.0.2.30:2",
		"[3]:[0]:[32]:[192.0.2.31]":{"prefix":"[3]:[0]:[32]:[192.0.2.31]","paths":[]}}}`
	set, err := StreamEVPNRoutes(strings.NewReader(src), 0)
	require.NoError(t, err)
	require.Len(t, set.Routes, 1)
	assert.Equal(t, int64(3), set.Routes[0].RouteType)
}

// TestStreamEVPNRoutes_BrokenEntryStopsCleanly covers a prefix whose value
// cannot be decoded. The walk must not carry on from the middle of a
// section, because everything after that point would be read as noise.
func TestStreamEVPNRoutes_BrokenEntryStopsCleanly(t *testing.T) {
	src := `{"192.0.2.30:2":{"rd":"192.0.2.30:2",` +
		`"[2]:[0]:[48]:[aa:bb:cc:00:10:01]":{"prefix":"[2]:[0]:[48]:[aa:bb:cc:00:10:01]","paths":[]},` +
		`"[2]:[0]:[48]:[aa:bb:cc:00:10:02]":"not an object",` +
		`"[2]:[0]:[48]:[aa:bb:cc:00:10:03]":{"prefix":"[2]:[0]:[48]:[aa:bb:cc:00:10:03]","paths":[]}}}`
	set, err := StreamEVPNRoutes(strings.NewReader(src), 0)
	require.NoError(t, err)
	assert.Equal(t, int64(3), set.Total)
	require.Len(t, set.Routes, 2)
	assert.Equal(t, "[2]:[0]:[48]:[aa:bb:cc:00:10:01]", set.Routes[0].Prefix)
	assert.Equal(t, "[2]:[0]:[48]:[aa:bb:cc:00:10:03]", set.Routes[1].Prefix)

	// A truncated document is an error rather than a partial answer.
	_, err = StreamEVPNRoutes(strings.NewReader(`{"192.0.2.30:2":{"rd":`), 0)
	require.Error(t, err)
}

// TestStreamPeerRoutes_LimitWithManyPaths pins that a prefix with several
// paths cannot push the result past the limit.
func TestStreamPeerRoutes_LimitWithManyPaths(t *testing.T) {
	var buf bytes.Buffer
	buf.WriteString(`{"routes":{`)
	for i := 0; i < 10; i++ {
		if i > 0 {
			buf.WriteString(",")
		}
		fmt.Fprintf(&buf, `"10.0.%d.0/24":[`, i)
		for j := 0; j < 5; j++ {
			if j > 0 {
				buf.WriteString(",")
			}
			fmt.Fprintf(&buf, `{"network":"10.0.%d.0/24","valid":true,"nexthops":[{"ip":"192.0.2.%d"}]}`, i, j+1)
		}
		buf.WriteString("]")
	}
	buf.WriteString(`},"totalPrefixCounter":10}`)

	set, err := StreamPeerRoutes(bytes.NewReader(buf.Bytes()), 7)
	require.NoError(t, err)
	assert.Len(t, set.Routes, 7)
	assert.True(t, set.Truncated)
	assert.Equal(t, int64(10), set.Total)
}

// TestFillEVPNPrefixParts_ExtraFields pins that the prefix length of a type
// 5 route is read next to the IP, so a version that appends further fields
// does not move it.
func TestFillEVPNPrefixParts_ExtraFields(t *testing.T) {
	route := EVPNRoute{Prefix: "[5]:[0]:[24]:[10.20.0.0]:[extra]"}
	fillEVPNPrefixParts(&route)
	assert.Equal(t, int64(5), route.RouteType)
	assert.Equal(t, "10.20.0.0/24", route.IP)
}

// TestRIBTruncatedOnDroppedEntries pins that a RIB result which does not
// hold everything the command reported says so, whichever reason applies.
func TestRIBTruncatedOnDroppedEntries(t *testing.T) {
	// An EVPN prefix that cannot be read is missing data.
	evpn := `{"192.0.2.30:2":{"rd":"192.0.2.30:2",` +
		`"[2]:[0]:[48]:[aa:bb:cc:00:10:01]":{"prefix":"[2]:[0]:[48]:[aa:bb:cc:00:10:01]","paths":[]},` +
		`"[2]:[0]:[48]:[aa:bb:cc:00:10:02]":"nope"}}`
	set, err := StreamEVPNRoutes(strings.NewReader(evpn), 0)
	require.NoError(t, err)
	assert.Len(t, set.Routes, 1)
	assert.Equal(t, int64(2), set.Total)
	assert.True(t, set.Truncated)

	// A peer route whose paths cannot be read is missing data too.
	peer := `{"routes":{"10.0.0.0/8":[{"network":"10.0.0.0/8"}],"10.1.0.0/16":"nope"}}`
	routes, err := StreamPeerRoutes(strings.NewReader(peer), 0)
	require.NoError(t, err)
	assert.Len(t, routes.Routes, 1)
	assert.True(t, routes.Truncated)

	// A complete answer still reports false.
	whole := `{"routes":{"10.0.0.0/8":[{"network":"10.0.0.0/8"}]}}`
	routes, err = StreamPeerRoutes(strings.NewReader(whole), 0)
	require.NoError(t, err)
	assert.False(t, routes.Truncated)
}
