// Copyright Mondoo, Inc. 2024, 2027
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"errors"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/os/resources/frr"
)

func TestInitFrrEvpnRouteTable(t *testing.T) {
	args, _, err := initFrrEvpnRouteTable(nil, map[string]*llx.RawData{})
	require.NoError(t, err)
	assert.Equal(t, int64(0), args["vni"].Value)
	assert.Equal(t, int64(5000), args["limit"].Value)
	assert.Equal(t, "frr.evpn.routeTable/all/limit/5000", args["__id"].Value)

	args, _, err = initFrrEvpnRouteTable(nil, map[string]*llx.RawData{
		"vni":   llx.IntData(4001),
		"limit": llx.IntData(50),
	})
	require.NoError(t, err)
	assert.Equal(t, int64(4001), args["vni"].Value)
	assert.Equal(t, "frr.evpn.routeTable/vni/4001/limit/50", args["__id"].Value)

	args, _, err = initFrrEvpnRouteTable(nil, map[string]*llx.RawData{
		"vni":   llx.IntData(4001),
		"limit": llx.IntData(500),
	})
	require.NoError(t, err)
	assert.Equal(t, "frr.evpn.routeTable/vni/4001/limit/500", args["__id"].Value)

	for _, bad := range []map[string]*llx.RawData{
		{"vni": llx.IntData(-1)},
		{"vni": llx.IntData(16777216)},
		{"vni": llx.StringData("4001")},
		{"limit": llx.IntData(0)},
	} {
		_, _, err := initFrrEvpnRouteTable(nil, bad)
		require.Error(t, err)
	}
}

func TestInitFrrBgpPeerRoutes(t *testing.T) {
	args, _, err := initFrrBgpPeerRoutes(nil, map[string]*llx.RawData{
		"peer": llx.StringData("swp1"),
	})
	require.NoError(t, err)
	assert.Equal(t, "advertised", args["direction"].Value)
	assert.Equal(t, "ipv4", args["afi"].Value)
	assert.Equal(t, "", args["vrf"].Value)
	assert.Equal(t, int64(5000), args["limit"].Value)
	assert.Equal(t, "frr.bgp.peerRoutes/default/ipv4/advertised/swp1/limit/5000", args["__id"].Value)

	args, _, err = initFrrBgpPeerRoutes(nil, map[string]*llx.RawData{
		"peer":      llx.StringData("2001:db8::1"),
		"direction": llx.StringData("Received"),
		"vrf":       llx.StringData("t-blue"),
		"afi":       llx.StringData("IPv6"),
	})
	require.NoError(t, err)
	assert.Equal(t, "received", args["direction"].Value)
	assert.Equal(t, "ipv6", args["afi"].Value)
	assert.Equal(t, "frr.bgp.peerRoutes/t-blue/ipv6/received/2001:db8::1/limit/5000", args["__id"].Value)

	args, _, err = initFrrBgpPeerRoutes(nil, map[string]*llx.RawData{
		"peer":  llx.StringData("swp1"),
		"limit": llx.IntData(25),
	})
	require.NoError(t, err)
	assert.Equal(t, "frr.bgp.peerRoutes/default/ipv4/advertised/swp1/limit/25", args["__id"].Value)
}

// TestInitFrrBgpPeerRoutes_Rejects covers the arguments that reach the vtysh
// command line.
func TestInitFrrBgpPeerRoutes_Rejects(t *testing.T) {
	tests := []struct {
		name string
		args map[string]*llx.RawData
	}{
		{"missing peer", map[string]*llx.RawData{}},
		{"wrong peer type", map[string]*llx.RawData{"peer": llx.IntData(1)}},
		{"command injection", map[string]*llx.RawData{"peer": llx.StringData(`x"; reboot; "`)}},
		{"shell substitution in vrf", map[string]*llx.RawData{
			"peer": llx.StringData("swp1"), "vrf": llx.StringData("$(id)"),
		}},
		{"space in peer", map[string]*llx.RawData{"peer": llx.StringData("swp1 swp2")}},
		{"unknown direction", map[string]*llx.RawData{
			"peer": llx.StringData("swp1"), "direction": llx.StringData("both"),
		}},
		{"unknown address family", map[string]*llx.RawData{
			"peer": llx.StringData("swp1"), "afi": llx.StringData("ipv5"),
		}},
		{"zero limit", map[string]*llx.RawData{
			"peer": llx.StringData("swp1"), "limit": llx.IntData(0),
		}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			_, _, err := initFrrBgpPeerRoutes(nil, tc.args)
			require.Error(t, err)
		})
	}
}

func TestFrrRIBIDs(t *testing.T) {
	assert.Equal(t, "frr.evpn.routeTable/all/limit/5000", frrEVPNRouteTableID(0, 5000))
	assert.Equal(t, "frr.evpn.routeTable/vni/100/limit/25", frrEVPNRouteTableID(100, 25))
	assert.Equal(t, "frr.bgp.peerRoutes/default/ipv4/advertised/swp1/limit/5000",
		frrPeerRoutesID("swp1", "advertised", "", "ipv4", 5000))
	assert.Equal(t, "frr.bgp.peerRoutes/cluster/l2vpn/received/192.0.2.1/limit/25",
		frrPeerRoutesID("192.0.2.1", "received", "cluster", "l2vpn", 25))
	assert.NotEqual(t, frrEVPNRouteTableID(100, 1), frrEVPNRouteTableID(100, 100))
	assert.NotEqual(t, frrPeerRoutesID("swp1", "advertised", "", "ipv4", 1),
		frrPeerRoutesID("swp1", "advertised", "", "ipv4", 100))
}

// TestFrrBgpPeerRoutesLoadValidates pins that the values which reach the
// vtysh command line are checked again when the resource is built from a
// recording rather than from init.
func TestFrrBgpPeerRoutesLoadValidates(t *testing.T) {
	// The direction and the address family are part of the command, so a
	// value that init would have rejected must not slip through later.
	for _, tc := range []struct {
		name      string
		direction string
		afi       string
	}{
		{"tampered direction", `x"; reboot; "`, "ipv4"},
		{"tampered address family", "advertised", `x"; reboot; "`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			res := &mqlFrrBgpPeerRoutes{}
			res.Peer = plugin.TValue[string]{Data: "swp1", State: plugin.StateIsSet}
			res.Direction = plugin.TValue[string]{Data: tc.direction, State: plugin.StateIsSet}
			res.Vrf = plugin.TValue[string]{Data: "", State: plugin.StateIsSet}
			res.Afi = plugin.TValue[string]{Data: tc.afi, State: plugin.StateIsSet}
			res.Limit = plugin.TValue[int64]{Data: 10, State: plugin.StateIsSet}

			_, _, err := res.load()
			require.Error(t, err)
		})
	}
}

func newBGPRibRuntime() *plugin.Runtime {
	return plugin.NewRuntime(nil, nil, false, nil, nil, nil, nil, nil)
}

func TestCreateBGPRoutesIDsAndUnreportedCommunities(t *testing.T) {
	a := frr.BGPRoute{
		Prefix: "10.0.0.0/8", PrefixLen: 8, Nexthop: "192.0.2.1",
		Peer: "192.0.2.2", ASPath: "65000", Origin: "IGP",
		Communities: []string{"65100:1"}, CommunitiesReported: true,
		ExtendedCommunities: []string{"RT:65100:1"}, ExtendedCommunitiesReported: true,
		RouteTargets: []string{"65100:1"}, RouteTargetsReported: true,
	}
	b := frr.BGPRoute{Prefix: "10.1.0.0/16", PrefixLen: 16, Nexthop: "192.0.2.3"}

	full, err := createBGPRoutes(newBGPRibRuntime(), "base", []frr.BGPRoute{a, b})
	require.NoError(t, err)
	require.Len(t, full, 2)
	id := func(r any) string { return r.(*mqlFrrBgpRoute).MqlID() }

	// Removing a route before b must not change b's id.
	after, err := createBGPRoutes(newBGPRibRuntime(), "base", []frr.BGPRoute{b})
	require.NoError(t, err)
	require.Len(t, after, 1)
	assert.Equal(t, id(full[1]), id(after[0]))
	assert.NotContains(t, id(full[1]), "/1/")

	// Two identical routes still get distinct ids.
	dup, err := createBGPRoutes(newBGPRibRuntime(), "base", []frr.BGPRoute{b, b})
	require.NoError(t, err)
	require.Len(t, dup, 2)
	assert.NotEqual(t, id(dup[0]), id(dup[1]))

	ra := full[0].(*mqlFrrBgpRoute)
	assert.Zero(t, ra.Communities.State&plugin.StateIsNull)
	assert.Zero(t, ra.ExtendedCommunities.State&plugin.StateIsNull)
	assert.Zero(t, ra.RouteTargets.State&plugin.StateIsNull)

	// A non-detail command does not report communities: they are null, not [].
	rb := full[1].(*mqlFrrBgpRoute)
	assert.NotZero(t, rb.Communities.State&plugin.StateIsNull)
	assert.NotZero(t, rb.LargeCommunities.State&plugin.StateIsNull)
	assert.NotZero(t, rb.ExtendedCommunities.State&plugin.StateIsNull)
	assert.NotZero(t, rb.RouteTargets.State&plugin.StateIsNull)
}

func TestFrrBgpPeerRoutesLoad_DetailFallbackAndWarnings(t *testing.T) {
	detailCmd := vtyshCommand("show bgp ipv4 unicast neighbor swp1 advertised-routes detail json")
	plainCmd := vtyshCommand("show bgp ipv4 unicast neighbor swp1 advertised-routes json")
	receivedDetailCmd := vtyshCommand("show bgp ipv4 unicast neighbor swp1 received-routes detail json")
	load := func(t *testing.T, conn *frrCmdConn, args map[string]*llx.RawData) (*mqlFrrBgpPeerRoutes, error) {
		t.Helper()
		res, err := NewResource(frrCmdRuntime(conn), "frr.bgp.peerRoutes", args)
		require.NoError(t, err)
		r := res.(*mqlFrrBgpPeerRoutes)
		_, _, err = r.load()
		return r, err
	}

	t.Run("detail command is used", func(t *testing.T) {
		conn := newFrrCmdConn()
		conn.out[detailCmd] = `{"advertisedRoutes":{"10.0.0.0/8":{"prefix":"10.0.0.0/8","paths":[{"path":"65000","community":{"string":"65100:1","list":["65100:1"]}}]}}}`
		r, err := load(t, conn, map[string]*llx.RawData{"peer": llx.StringData("swp1")})
		require.NoError(t, err)
		assert.Contains(t, conn.seen, detailCmd)
		entries, err := r.entries()
		require.NoError(t, err)
		require.Len(t, entries, 1)
		route := entries[0].(*mqlFrrBgpRoute)
		assert.Equal(t, []any{"65100:1"}, route.Communities.Data)
		assert.Zero(t, route.Communities.State&plugin.StateIsNull)
	})

	t.Run("falls back when detail is unknown", func(t *testing.T) {
		conn := newFrrCmdConn()
		conn.out[detailCmd] = "% Unknown command: detail\n"
		conn.status[detailCmd] = 1
		conn.out[plainCmd] = `{"advertisedRoutes":{"10.0.0.0/8":{"network":"10.0.0.0/8","nextHop":"192.0.2.1","valid":true}}}`
		r, err := load(t, conn, map[string]*llx.RawData{"peer": llx.StringData("swp1")})
		require.NoError(t, err)
		assert.Equal(t, []string{detailCmd, plainCmd}, conn.seen)
		available, err := r.available()
		require.NoError(t, err)
		assert.True(t, available)
		entries, err := r.entries()
		require.NoError(t, err)
		require.Len(t, entries, 1)
		route := entries[0].(*mqlFrrBgpRoute)
		assert.NotZero(t, route.Communities.State&plugin.StateIsNull)
		assert.NotZero(t, route.RouteTargets.State&plugin.StateIsNull)
	})

	t.Run("soft reconfiguration warning is unavailable", func(t *testing.T) {
		conn := newFrrCmdConn()
		conn.out[receivedDetailCmd] = `{"warning":"Inbound soft reconfiguration not enabled"}`
		r, err := load(t, conn, map[string]*llx.RawData{
			"peer": llx.StringData("swp1"), "direction": llx.StringData("received"),
		})
		require.NoError(t, err)
		available, err := r.available()
		require.NoError(t, err)
		assert.False(t, available)
	})

	t.Run("unknown neighbor warning is an error", func(t *testing.T) {
		conn := newFrrCmdConn()
		conn.out[detailCmd] = `{"warning":"No such neighbor or address family"}`
		_, err := load(t, conn, map[string]*llx.RawData{"peer": llx.StringData("swp1")})
		require.Error(t, err)
		assert.Contains(t, err.Error(), "No such neighbor")
	})

	t.Run("nonzero exit status is an error", func(t *testing.T) {
		conn := newFrrCmdConn()
		conn.status[detailCmd] = 1
		conn.stderr[detailCmd] = "vtysh failed"
		_, err := load(t, conn, map[string]*llx.RawData{"peer": llx.StringData("swp1")})
		require.Error(t, err)
		assert.Contains(t, err.Error(), "exit status 1")
	})

	t.Run("PAM refusal is forbidden", func(t *testing.T) {
		conn := newFrrCmdConn()
		conn.stderr[detailCmd] = frrPAMRefusalStderr
		_, err := load(t, conn, map[string]*llx.RawData{"peer": llx.StringData("swp1")})
		require.Error(t, err)
		assert.True(t, errors.Is(err, llx.ErrForbidden), err.Error())
	})
}

func TestFrrEvpnRouteTableLoad_VtyshRefusalAndUnknownVNI(t *testing.T) {
	cmdAll := vtyshCommand("show bgp l2vpn evpn json")
	cmdVNI := vtyshCommand("show bgp l2vpn evpn route vni 4001 json")
	load := func(t *testing.T, conn *frrCmdConn, vni int64) (*mqlFrrEvpnRouteTable, error) {
		t.Helper()
		res, err := NewResource(frrCmdRuntime(conn), "frr.evpn.routeTable", map[string]*llx.RawData{
			"vni": llx.IntData(vni), "limit": llx.IntData(5000),
		})
		require.NoError(t, err)
		r := res.(*mqlFrrEvpnRouteTable)
		_, err = r.load()
		return r, err
	}

	t.Run("PAM refusal is forbidden", func(t *testing.T) {
		conn := newFrrCmdConn()
		conn.stderr[cmdAll] = frrPAMRefusalStderr
		_, err := load(t, conn, 0)
		require.Error(t, err)
		assert.True(t, errors.Is(err, llx.ErrForbidden), err.Error())
	})

	t.Run("bare empty vni is not found", func(t *testing.T) {
		conn := newFrrCmdConn()
		conn.out[cmdVNI] = "{}"
		_, err := load(t, conn, 4001)
		require.Error(t, err)
		assert.True(t, errors.Is(err, llx.ErrNotFound), err.Error())
	})

	t.Run("known empty vni is an empty table", func(t *testing.T) {
		conn := newFrrCmdConn()
		conn.out[cmdVNI] = `{"numPrefix":0,"numPaths":0}`
		r, err := load(t, conn, 4001)
		require.NoError(t, err)
		total, err := r.total()
		require.NoError(t, err)
		assert.Equal(t, int64(0), total)
	})

	t.Run("malformed empty table is empty", func(t *testing.T) {
		conn := newFrrCmdConn()
		conn.out[cmdAll] = `{,"numPrefix":0,"numPaths":0}`
		r, err := load(t, conn, 0)
		require.NoError(t, err)
		total, err := r.total()
		require.NoError(t, err)
		assert.Equal(t, int64(0), total)
	})

	t.Run("nonzero exit status is an error", func(t *testing.T) {
		conn := newFrrCmdConn()
		conn.status[cmdAll] = 1
		conn.stderr[cmdAll] = "vtysh failed"
		_, err := load(t, conn, 0)
		require.Error(t, err)
		assert.Contains(t, err.Error(), "exit status 1")
	})
}
