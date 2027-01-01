// Copyright Mondoo, Inc. 2024, 2027
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"errors"
	"sync/atomic"
	"testing"

	"github.com/spf13/afero"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/inventory"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/os/connection/mock"
	"go.mondoo.com/mql/providers/os/connection/shared"
	"go.mondoo.com/mql/providers/os/id/networki"
	"go.mondoo.com/mql/providers/os/resources/networkinterface"
	"go.mondoo.com/mql/types"
	"go.mondoo.com/mql/utils/syncx"
)

func TestRouteDetailData(t *testing.T) {
	// Synthetic: a detail the route source did not report reads null, not
	// an empty string that no comparison matches.
	empty := routeDetailData("")
	assert.Nil(t, empty.Value)

	// Measured: the protocol of the default route on CentOS Stream 10.
	set := routeDetailData("dhcp")
	assert.Equal(t, types.String, set.Type)
	assert.Equal(t, "dhcp", set.Value)
}

type countingConnection struct {
	*mock.Connection
	command string
	runs    atomic.Int32
}

func (c *countingConnection) RunCommand(command string) (*shared.Command, error) {
	if command == c.command {
		c.runs.Add(1)
	}
	return c.Connection.RunCommand(command)
}

func TestNetworkDetectsInterfacesOnce(t *testing.T) {
	// Measured: the route table fixture is CentOS Stream 10. Interfaces and
	// routes both need the interfaces, which `ip addr show` detects.
	pf := &inventory.Platform{Name: "centos", Family: []string{"redhat", "linux", "unix", "os"}}
	mockConn, err := mock.New(0, &inventory.Asset{Platform: pf},
		mock.WithPath("./networkinterface/testdata/linux_routes_centos-stream10.toml"))
	require.NoError(t, err)
	conn := &countingConnection{Connection: mockConn, command: "ip addr show"}
	runtime := &plugin.Runtime{Connection: conn, Resources: &syncx.Map[plugin.Resource]{}, Callback: &providerCallbacks{}}

	n := &mqlNetwork{MqlRuntime: runtime}
	_, err = n.interfaces()
	require.NoError(t, err)
	_, err = n.routes()
	require.NoError(t, err)

	assert.Equal(t, int32(1), conn.runs.Load())
}

// Synthetic: a container image (an in-memory filesystem with no /proc and no
// /sys) has no network. v13 read interfaces and neighbors as null and routes
// as an error; none of them is a failure of the scan.
func TestNetworkWithoutRunningSystem(t *testing.T) {
	pf := &inventory.Platform{Name: "alpine", Family: []string{"linux", "unix", "os"}}
	newNetwork := func(t *testing.T) *mqlNetwork {
		return &mqlNetwork{MqlRuntime: memFSRuntimeOn(t, afero.NewMemMapFs(), pf)}
	}

	t.Run("v13 behavior keeps interfaces and neighbors null", func(t *testing.T) {
		withStructuredErrors(t, false)
		n := newNetwork(t)

		res, err := n.interfaces()
		require.NoError(t, err)
		assert.Nil(t, res)
		assert.True(t, n.Interfaces.IsNull())

		res, err = n.neighbors()
		require.NoError(t, err)
		assert.Nil(t, res)
		assert.True(t, n.Neighbors.IsNull())
	})

	t.Run("structured errors", func(t *testing.T) {
		withStructuredErrors(t, true)
		n := newNetwork(t)

		_, err := n.interfaces()
		assert.ErrorIs(t, err, llx.ErrNotApplicable)
		_, err = n.neighbors()
		assert.ErrorIs(t, err, llx.ErrNotApplicable)
	})

	t.Run("routes are not applicable", func(t *testing.T) {
		withStructuredErrors(t, false)
		_, err := newNetwork(t).routes()
		assert.ErrorIs(t, err, llx.ErrNotApplicable)
	})
}

// Measured: macOS 27.2 VM, local scan as a regular user, 2026-12-05: ifconfig
// printed 02:00:00:00:00:00 for every interface. The address and the vendor
// derived from it are unknown, never the placeholder.
func TestInterfaceMAC(t *testing.T) {
	withheld := networki.Interface{Name: "en0", MACErr: networki.ErrLinkLayerRedacted}
	read := networki.Interface{Name: "en0", MACAddress: "12:0f:f3:92:83:40", Vendor: ""}

	t.Run("v13 behavior: null", func(t *testing.T) {
		assert.Nil(t, interfaceMAC(withheld).Value)
		assert.NoError(t, interfaceMAC(withheld).Error)
		assert.Nil(t, interfaceVendor(withheld).Value)
	})

	t.Run("structured errors: forbidden", func(t *testing.T) {
		enableStructuredErrorsForTest(t)
		for _, d := range []*llx.RawData{interfaceMAC(withheld), interfaceVendor(withheld)} {
			require.Error(t, d.Error)
			assert.True(t, errors.Is(d.Error, llx.ErrForbidden))
			assert.ErrorIs(t, d.Error, networki.ErrLinkLayerRedacted)
			assert.Equal(t, types.String, d.Type)
		}
	})

	t.Run("address read", func(t *testing.T) {
		enableStructuredErrorsForTest(t)
		d := interfaceMAC(read)
		assert.NoError(t, d.Error)
		assert.Equal(t, "12:0f:f3:92:83:40", d.Value)
	})
}

func TestIPAddressID(t *testing.T) {
	// Measured: Debian 13.8, 2026-12-31. bond0 and the VLAN bond0.100 on it
	// have the same link-local address; only bond0 has a gateway.
	ip, ok := networki.NewIPAddress("fe80::28ec:87ff:fe96:6b35")
	require.True(t, ok)
	assert.NotEqual(t, ipAddressID("bond0", ip), ipAddressID("bond0.100", ip))
}

func TestRouteID(t *testing.T) {
	// Measured: Debian 13.8, 2026-12-31, the same prefix added with metric 100
	// and with metric 600.
	route := networkinterface.Route{Destination: "203.0.113.0/24", Interface: "bond0", Table: "main", Metric: 100}
	backup := route
	backup.Metric = 600
	assert.NotEqual(t, routeID(route), routeID(backup))

	// Synthetic: the same route in the table of a VRF; the measured VRF route
	// was on another interface.
	vrf := route
	vrf.Table = "1005"
	assert.NotEqual(t, routeID(route), routeID(vrf))
}

func TestCompareDefaultRoutes(t *testing.T) {
	// Synthetic: orders of default routes; no target showed all of them.
	assert.Negative(t, compareDefaultRoutes("main", 100, "main", 600), "the lowest metric wins")
	assert.Negative(t, compareDefaultRoutes("main", 1024, "1005", 0), "the main table comes before a VRF")
	assert.Positive(t, compareDefaultRoutes("1005", 0, "", 1024), "no table is the main one")
	assert.Zero(t, compareDefaultRoutes("main", 0, "", 0), "equal routes keep their order")
}

// network.interfaces and the cloud instance metadata both build ipAddress
// resources with every field already supplied, and NewResource runs the init
// on each one. The init has to hand those straight back: resolving the host's
// primary address for them would replace every address on every interface with
// that one address.
//
// The nil runtime is the point of the test. Reaching past the fast path is
// what a regression here looks like, and with nothing to reach for it fails
// loudly instead of quietly returning the wrong address.
func TestInitIpAddressPassesThroughSuppliedArgs(t *testing.T) {
	args := map[string]*llx.RawData{
		"__id":      llx.StringData("10.91.0.2"),
		"ip":        llx.IPData(llx.ParseIP("10.91.0.2")),
		"cidr":      llx.IPData(llx.ParseIP("10.91.0.2/24")),
		"subnet":    llx.IPData(llx.ParseIP("10.91.0.0/24")),
		"broadcast": llx.IPData(llx.ParseIP("10.91.0.255")),
		"gateway":   llx.IPData(llx.ParseIP("10.91.0.1")),
	}

	got, res, err := initIpAddress(nil, args)
	require.NoError(t, err)
	assert.Nil(t, res, "a supplied address must not be resolved into a different resource")
	assert.Equal(t, args, got)
}

// A single field is still a supplied address, not a request to resolve one.
// cloudInstance builds these from metadata that carries the address alone.
func TestInitIpAddressPassesThroughAPartialAddress(t *testing.T) {
	args := map[string]*llx.RawData{
		"ip": llx.IPData(llx.ParseIP("192.168.65.3")),
	}

	got, res, err := initIpAddress(nil, args)
	require.NoError(t, err)
	assert.Nil(t, res)
	assert.Equal(t, args, got)
}

// The default route names its source address. ipAddress has to answer with the
// resource of the interface that carries it, which has the network context.
func TestInitIpAddressResolvesTheRouteSource(t *testing.T) {
	// Measured: the routes are those of CentOS Stream 10, whose default route
	// has the source 172.17.2.44.
	pf := &inventory.Platform{Name: "centos", Family: []string{"redhat", "linux", "unix", "os"}}
	conn, err := mock.New(0, &inventory.Asset{Platform: pf},
		mock.WithPath("./networkinterface/testdata/linux_routes_centos-stream10.toml"))
	require.NoError(t, err)
	runtime := &plugin.Runtime{Connection: conn, Resources: &syncx.Map[plugin.Resource]{}, Callback: &providerCallbacks{}}
	res, err := CreateResource(runtime, "network", map[string]*llx.RawData{})
	require.NoError(t, err)
	n := res.(*mqlNetwork)

	// Synthetic: the interface addresses, which the fixture does not hold.
	addr := func(ip string) *mqlIpAddress {
		return &mqlIpAddress{Ip: plugin.TValue[llx.RawIP]{Data: llx.ParseIP(ip), State: plugin.StateIsSet}}
	}
	other, source := addr("10.0.0.7"), addr("172.17.2.44")
	n.Interfaces = plugin.TValue[[]any]{State: plugin.StateIsSet, Data: []any{
		&mqlNetworkInterface{Ips: plugin.TValue[[]any]{State: plugin.StateIsSet, Data: []any{other}}},
		&mqlNetworkInterface{Ips: plugin.TValue[[]any]{State: plugin.StateIsSet, Data: []any{source}}},
	}}
	_, got, err := initIpAddress(runtime, map[string]*llx.RawData{})
	require.NoError(t, err)
	assert.Same(t, source, got)

	// Synthetic: no interface reports the source address; no target showed
	// this.
	n.Interfaces.Data = n.Interfaces.Data[:1]
	_, got, err = initIpAddress(runtime, map[string]*llx.RawData{})
	require.NoError(t, err)
	bare := got.(*mqlIpAddress)
	assert.Equal(t, "172.17.2.44", bare.Ip.Data.IP.String())
	assert.True(t, bare.Cidr.IsNull())
	assert.NotEqual(t, "172.17.2.44", bare.__id, "the cloud instance's address has this ID")

	// Synthetic: an unnumbered host has the address on lo as well. The one on
	// the route's interface wins, although lo is listed first.
	onLo, onRoute := addr("172.17.2.44"), addr("172.17.2.44")
	n.Interfaces.Data = []any{&mqlNetworkInterface{Ips: plugin.TValue[[]any]{State: plugin.StateIsSet, Data: []any{onLo}}}}
	defaults := n.GetRoutes().Data.GetDefaults()
	require.NoError(t, defaults.Error)
	for _, r := range defaults.Data {
		r.(*mqlNetworkRoute).Iface = plugin.TValue[*mqlNetworkInterface]{State: plugin.StateIsSet, Data: &mqlNetworkInterface{
			Ips: plugin.TValue[[]any]{State: plugin.StateIsSet, Data: []any{onRoute}},
		}}
	}
	_, got, err = initIpAddress(runtime, map[string]*llx.RawData{})
	require.NoError(t, err)
	assert.Same(t, onRoute, got)
}
