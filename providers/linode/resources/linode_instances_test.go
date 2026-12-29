// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"

	"github.com/linode/linodego"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/inventory"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/linode/connection"
)

// Synthetic: from https://techdocs.akamai.com/linode-api/reference/get-linode-instances
const instanceJSON = `{"id":123,"label":"linode123","region":"us-east","image":"linode/debian10","type":"g6-standard-1","status":"running","hypervisor":"kvm","ipv4":["203.0.113.1","192.0.2.1"],"ipv6":"c001:d00d::1337/128","tags":["example tag"],"created":"2018-01-01T00:01:01","updated":"2018-01-01T00:01:01","backups":{"available":true,"enabled":true,"last_successful":"2018-01-01T00:01:01","schedule":{"day":"Saturday","window":"W22"}},"watchdog_enabled":true,"disk_encryption":"enabled","has_user_data":true,"lke_cluster_id":null,"maintenance_policy":"linode/migrate"}`

// Synthetic: an LKE node without backups and without an image; no target showed this.
const instanceLKENode = `{"id":456,"label":"lke-node","region":"us-east","image":null,"type":"g6-standard-2","status":"running","ipv4":["192.0.2.5"],"ipv6":"","tags":[],"backups":{"available":false,"enabled":false,"last_successful":null,"schedule":{"day":null,"window":null}},"watchdog_enabled":true,"disk_encryption":"disabled","lke_cluster_id":12345}`

// Synthetic: instanceJSON and instanceLKENode, with firewalls attached
// directly and through an interface.
func TestInstances(t *testing.T) {
	r, _ := testRoot(t, apiRoutes{
		"/linode/instances": page(instanceJSON, instanceLKENode),
		"/networking/firewalls": page(
			// Attached directly.
			`{"id":1,"label":"direct","status":"enabled","rules":{"inbound_policy":"DROP","outbound_policy":"ACCEPT"},"entities":[{"id":123,"label":"linode123","type":"linode","url":"/v4/linode/instances/123","parent_entity":null}]}`,
			// Attached to an interface of instance 123.
			`{"id":2,"label":"iface","status":"enabled","rules":{"inbound_policy":"DROP","outbound_policy":"ACCEPT"},"entities":[{"id":99,"label":"eth0","type":"linode_interface","url":"/v4/linode/instances/123/interfaces/99","parent_entity":{"id":123,"label":"linode123","type":"linode","url":"/v4/linode/instances/123"}}]}`,
			// Attached to something else.
			`{"id":3,"label":"nb","status":"enabled","rules":{"inbound_policy":"DROP","outbound_policy":"ACCEPT"},"entities":[{"id":123,"label":"nb","type":"nodebalancer","url":"/v4/nodebalancers/123","parent_entity":null}]}`,
		),
		"/volumes": page(
			`{"id":11,"label":"attached","status":"active","region":"us-east","size":20,"linode_id":123,"encryption":"enabled"}`,
			`{"id":12,"label":"detached","status":"active","region":"us-east","size":20,"linode_id":null,"encryption":"disabled"}`,
		),
		"/lke/clusters": page(`{"id":12345,"label":"cluster","region":"us-east","status":"ready","k8s_version":"1.31","control_plane":{"high_availability":true}}`),
	})
	list := r.GetInstances()
	require.NoError(t, list.Error)
	require.Len(t, list.Data, 2)

	inst := list.Data[0].(*mqlLinodeInstance)
	assert.Equal(t, int64(123), inst.Id.Data)
	assert.Equal(t, "us-east", inst.Region.Data)
	assert.Equal(t, "linode/debian10", inst.Image.Data)
	assert.Equal(t, []any{"203.0.113.1", "192.0.2.1"}, inst.Ipv4.Data)
	assert.True(t, inst.BackupsEnabled.Data)
	assert.Equal(t, "Saturday", inst.BackupsScheduleDay.Data)
	assert.Equal(t, "W22", inst.BackupsScheduleWindow.Data)
	assert.Equal(t, 2018, inst.LastBackupAt.Data.Year())
	assert.Equal(t, true, inst.DiskEncrypted.Data)
	assert.True(t, inst.HasUserData.Data)

	fws := inst.GetFirewalls()
	require.NoError(t, fws.Error)
	ids := []int64{}
	for _, f := range fws.Data {
		ids = append(ids, f.(*mqlLinodeFirewall).Id.Data)
	}
	assert.Equal(t, []int64{1, 2}, ids, "direct and interface attachments count, a NodeBalancer with the same id does not")

	vols := inst.GetVolumes()
	require.NoError(t, vols.Error)
	require.Len(t, vols.Data, 1)
	assert.Equal(t, int64(11), vols.Data[0].(*mqlLinodeVolume).Id.Data)

	assert.True(t, inst.GetLkeCluster().IsNull(), "an instance that is not an LKE node has no cluster")

	node := list.Data[1].(*mqlLinodeInstance)
	assert.False(t, node.BackupsEnabled.Data)
	assert.True(t, node.LastBackupAt.IsNull())
	assert.True(t, node.Image.IsNull())
	cl := node.GetLkeCluster()
	require.NoError(t, cl.Error)
	require.NotNil(t, cl.Data)
	assert.Equal(t, int64(12345), cl.Data.Id.Data)
	fws = node.GetFirewalls()
	require.NoError(t, fws.Error)
	assert.Empty(t, fws.Data)
}

// Synthetic: a nil address the SDK can hand back, and no addresses.
func TestIPStrings(t *testing.T) {
	a := net.ParseIP("192.0.2.1")
	assert.Equal(t, []string{"192.0.2.1"}, ipStrings([]*net.IP{nil, &a}))
	assert.Empty(t, ipStrings(nil))
}

// Synthetic: one address per range the split has to tell apart; no target
// showed these.
func TestSplitIPv4(t *testing.T) {
	public, private := splitIPv4([]string{
		"172.105.44.9",    // public
		"192.168.139.21",  // Linode private network, 192.168.128.0/17
		"10.0.0.5",        // RFC 1918
		"172.16.4.1",      // RFC 1918
		"172.32.0.1",      // just outside 172.16.0.0/12
		"100.64.0.1",      // shared address space, RFC 6598
		"100.128.0.1",     // just outside 100.64.0.0/10
		"169.254.10.10",   // link-local
		"127.0.0.1",       // loopback
		"2600:3c01::1",    // not IPv4
		"not-an-address",  // not an address
		"::ffff:10.0.0.9", // IPv4-mapped private address
	})
	assert.Equal(t, []string{"172.105.44.9", "172.32.0.1", "100.128.0.1"}, public)
	assert.Equal(t, []string{"192.168.139.21", "10.0.0.5", "172.16.4.1", "100.64.0.1", "169.254.10.10", "127.0.0.1", "::ffff:10.0.0.9"}, private)

	public, private = splitIPv4(nil)
	assert.Empty(t, public)
	assert.Empty(t, private)
}

// Synthetic: the forms the API can give the SLAAC address in, and the
// address kinds that are not routable; no target showed these.
func TestIsPublicIPv6(t *testing.T) {
	assert.True(t, isPublicIPv6("2600:3c01::f03c:91ff:fe24:3a2f/128"))
	assert.True(t, isPublicIPv6("2600:3c01::f03c:91ff:fe24:3a2f"), "without a prefix length")
	assert.False(t, isPublicIPv6("fe80::f03c:91ff:fe24:3a2f/64"), "link-local")
	assert.False(t, isPublicIPv6("fd00::1/64"), "unique local")
	assert.False(t, isPublicIPv6("::1/128"), "loopback")
	assert.False(t, isPublicIPv6("203.0.113.1"), "an IPv4 address")
	assert.False(t, isPublicIPv6(""))
	assert.False(t, isPublicIPv6("not-an-address"))
}

// Synthetic: instances that differ only in their addresses and in the
// firewalls attached to them; no target showed this layout.
func TestInstanceInternetReachable(t *testing.T) {
	inst := func(id int, ipv4, ipv6 string) string {
		return `{"id":` + strconv.Itoa(id) + `,"label":"i","region":"us-east","type":"g6-nanode-1","status":"running","ipv4":[` + ipv4 + `],"ipv6":` + ipv6 + `}`
	}
	fw := func(id int, status, policy, inbound, entities string) string {
		return `{"id":` + strconv.Itoa(id) + `,"label":"fw","status":"` + status + `","rules":{"inbound_policy":"` + policy + `","outbound_policy":"ACCEPT","inbound":[` + inbound + `]},"entities":[` + entities + `]}`
	}
	const openSSH = `{"action":"ACCEPT","addresses":{"ipv4":["0.0.0.0/0"]},"ports":"22","protocol":"TCP"}`
	const officeSSH = `{"action":"ACCEPT","addresses":{"ipv4":["192.0.2.0/24"]},"ports":"22","protocol":"TCP"}`
	linode := func(id int) string { return `{"id":` + strconv.Itoa(id) + `,"type":"linode"}` }

	r, calls := testRoot(t, apiRoutes{
		"/linode/instances": page(
			inst(1, `"172.105.44.9","192.168.139.21"`, `"2600:3c01::f03c:91ff:fe24:3a2f/128"`), // public, no firewall
			inst(2, `"172.105.44.10"`, `null`),                                                 // public, closed firewall
			inst(3, `"172.105.44.11"`, `null`),                                                 // public, firewall open on SSH
			inst(4, `"172.105.44.12"`, `null`),                                                 // public, only a disabled firewall
			inst(5, `"192.168.139.22"`, `null`),                                                // private only, no firewall
			inst(6, `"172.105.44.13"`, `null`),                                                 // public, firewall with ACCEPT policy
			inst(7, `"172.105.44.14"`, `null`),                                                 // public, a closed and an open firewall
			inst(8, `"10.0.0.8"`, `"2600:3c01::8/128"`),                                        // public IPv6 only, no firewall
			inst(9, `"172.105.44.15"`, `null`),                                                 // public, closed firewall on its interface
			inst(10, `"172.105.44.16"`, `null`),                                                // public, a disabled open and an enabled closed firewall
		),
		"/networking/firewalls": page(
			fw(20, "enabled", "DROP", officeSSH, linode(2)+","+linode(7)),
			fw(21, "enabled", "DROP", openSSH, linode(3)+","+linode(7)),
			fw(22, "disabled", "DROP", officeSSH, linode(4)),
			fw(23, "enabled", "ACCEPT", "", linode(6)),
			fw(24, "enabled", "DROP", "", `{"id":900,"type":"linode_interface","parent_entity":{"id":9,"type":"linode"}}`),
			fw(25, "disabled", "ACCEPT", openSSH, linode(10)),
			fw(26, "enabled", "DROP", officeSSH, linode(10)),
		),
	})
	list := r.GetInstances()
	require.NoError(t, list.Error)
	want := map[int64]struct{ hasPublic, reachable bool }{
		1:  {true, true},
		2:  {true, false},
		3:  {true, true},
		4:  {true, true},
		5:  {false, false},
		6:  {true, true},
		7:  {true, true},
		8:  {true, true},
		9:  {true, false},
		10: {true, false},
	}
	require.Len(t, list.Data, len(want))
	for _, x := range list.Data {
		i := x.(*mqlLinodeInstance)
		assert.Equal(t, want[i.Id.Data].hasPublic, i.HasPublicIp.Data, "hasPublicIp of instance %d", i.Id.Data)
		got := i.GetInternetReachable()
		require.NoError(t, got.Error)
		assert.Equal(t, want[i.Id.Data].reachable, got.Data, "internetReachable of instance %d", i.Id.Data)
	}
	first := list.Data[0].(*mqlLinodeInstance)
	assert.Equal(t, []any{"172.105.44.9"}, first.PublicIpv4.Data)
	assert.Equal(t, []any{"192.168.139.21"}, first.PrivateIpv4.Data)
	assert.True(t, first.InterfaceGeneration.IsNull(), "an instance the API gives no generation for")
	assert.Equal(t, 1, calls.get("/networking/firewalls"), "the firewall list is read once for every instance")
}

// Synthetic: a refused firewall list; no target showed this.
func TestInstanceInternetReachableRefused(t *testing.T) {
	r, _ := testRoot(t, apiRoutes{
		"/linode/instances": page(
			`{"id":1,"label":"pub","region":"us-east","type":"g6-nanode-1","status":"running","ipv4":["172.105.44.9"]}`,
			`{"id":2,"label":"priv","region":"us-east","type":"g6-nanode-1","status":"running","ipv4":["192.168.139.21"]}`,
		),
		"/networking/firewalls": `!403 {"errors":[{"reason":"Unauthorized"}]}`,
	})
	list := r.GetInstances()
	require.NoError(t, list.Error)
	got := list.Data[0].(*mqlLinodeInstance).GetInternetReachable()
	require.Error(t, got.Error, "an unreadable firewall list is not read as an open instance")
	assert.True(t, errors.Is(got.Error, llx.ErrForbidden))

	private := list.Data[1].(*mqlLinodeInstance).GetInternetReachable()
	require.NoError(t, private.Error, "an instance without a public address needs no firewall list")
	assert.False(t, private.Data)
}

// Synthetic: the interface examples of
// https://techdocs.akamai.com/linode-api/reference/get-linode-interfaces
// (public, VLAN, VPC), with a 1:1 NAT address added to the VPC interface.
const linodeInterfaces = `
  {"created":"2025-01-01T00:01:01","default_route":{"ipv4":true,"ipv6":true},"firewall_id":5678,"id":1234,"mac_address":"22:00:AB:CD:EF:01","public":{"ipv4":{"addresses":[{"address":"172.30.0.50","primary":true}],"shared":[]},"ipv6":{"ranges":[],"shared":[],"slaac":[{"address":"2001:db8:5f09:12d6:e014:e11a:aca2:cfa3","prefix":64}]}},"updated":"2025-01-01T00:01:01","version":1,"vlan":null,"vpc":null},
  {"created":"2025-01-01T00:01:01","default_route":{"ipv4":false,"ipv6":false},"id":1235,"mac_address":"22:00:AB:CD:EF:02","public":null,"updated":"2025-01-01T00:01:01","version":1,"vlan":{"ipam_address":"10.0.0.1/24","vlan_label":"my-vlan"},"vpc":null},
  {"created":"2025-01-01T00:01:01","default_route":{"ipv4":false},"id":1236,"mac_address":"22:00:AB:CD:EF:03","public":null,"updated":"2025-01-01T00:02:01","version":1,"vlan":null,"vpc":{"ipv4":{"addresses":[{"address":"192.168.22.3","primary":true,"nat_1_1_address":"172.30.0.60"},{"address":"192.168.22.4","primary":false,"nat_1_1_address":null}],"ranges":[{"range":"192.168.22.16/28"},{"range":"192.168.22.32/28"}]},"subnet_id":4321,"vpc_id":8765}}`

func checkLinodeInterfaces(t *testing.T, data []any) {
	t.Helper()
	require.Len(t, data, 3)

	pub := data[0].(*mqlLinodeInstanceInterface)
	assert.Equal(t, int64(1234), pub.Id.Data)
	assert.Equal(t, "linode", pub.Generation.Data)
	assert.Equal(t, "public", pub.Purpose.Data)
	assert.True(t, pub.ConfigId.IsNull())
	assert.True(t, pub.Active.Data)
	assert.True(t, pub.Primary.Data)
	assert.Equal(t, "22:00:AB:CD:EF:01", pub.MacAddress.Data)
	assert.Equal(t, []any{"172.30.0.50"}, pub.Ipv4Addresses.Data)
	assert.Empty(t, pub.Nat1To1Addresses.Data)
	assert.Zero(t, pub.cacheVpcId, "a public interface keeps no VPC id")
	assert.True(t, pub.VlanLabel.IsNull())

	vlan := data[1].(*mqlLinodeInstanceInterface)
	assert.Equal(t, "vlan", vlan.Purpose.Data)
	assert.False(t, vlan.Primary.Data)
	assert.Equal(t, "my-vlan", vlan.VlanLabel.Data)
	assert.Equal(t, "10.0.0.1/24", vlan.IpamAddress.Data)
	assert.Empty(t, vlan.Ipv4Addresses.Data)

	vpc := data[2].(*mqlLinodeInstanceInterface)
	assert.Equal(t, "vpc", vpc.Purpose.Data)
	assert.False(t, vpc.Primary.Data, "a default route that is set to false")
	assert.Equal(t, 8765, vpc.cacheVpcId)
	assert.Equal(t, 4321, vpc.cacheSubnetId)
	assert.Equal(t, []any{"192.168.22.3", "192.168.22.4"}, vpc.Ipv4Addresses.Data)
	assert.Equal(t, []any{"172.30.0.60"}, vpc.Nat1To1Addresses.Data, "a null mapping is left out")
	assert.Equal(t, []any{"192.168.22.16/28", "192.168.22.32/28"}, vpc.IpRanges.Data)
	assert.True(t, vpc.IpamAddress.IsNull())

	fws := pub.GetFirewalls()
	require.NoError(t, fws.Error)
	require.Len(t, fws.Data, 1)
	assert.Equal(t, int64(5678), fws.Data[0].(*mqlLinodeFirewall).Id.Data)
	fws = vpc.GetFirewalls()
	require.NoError(t, fws.Error)
	assert.Empty(t, fws.Data, "the firewall of another interface is not this one's")
}

const linodeInterfaceInstance = `{"id":123,"label":"new","region":"us-east","type":"g6-nanode-1","status":"running","interface_generation":"linode"}`

// A firewall on interface 1234, and one on the instance whose id is also the
// id of an interface.
var linodeInterfaceFirewalls = page(
	`{"id":5678,"label":"iface","status":"enabled","rules":{},"entities":[{"id":1234,"type":"linode_interface","parent_entity":{"id":123,"type":"linode"}}]}`,
	`{"id":5679,"label":"other","status":"enabled","rules":{},"entities":[{"id":1236,"type":"linode"}]}`,
)

// Synthetic: linodeInterfaces under the `interfaces` key the API reference
// documents for this list.
func TestInstanceLinodeInterfaces(t *testing.T) {
	r, calls := testRoot(t, apiRoutes{
		"/linode/instances":                page(linodeInterfaceInstance),
		"/linode/instances/123/interfaces": `{"interfaces":[` + linodeInterfaces + `]}`,
		"/networking/firewalls":            linodeInterfaceFirewalls,
	})
	list := r.GetInstances()
	require.NoError(t, list.Error)
	inst := list.Data[0].(*mqlLinodeInstance)
	assert.Equal(t, "linode", inst.InterfaceGeneration.Data)
	ifaces := inst.GetInterfaces()
	require.NoError(t, ifaces.Error)
	checkLinodeInterfaces(t, ifaces.Data)
	assert.Equal(t, 1, calls.get("/linode/instances/123/interfaces"), "an answer without paging is read once")
	assert.Equal(t, 0, calls.get("/linode/instances/123/configs"))
}

// Synthetic: linodeInterfaces in the paged `data` envelope that linodego
// expects for this list, split over two pages.
func TestInstanceLinodeInterfacesPaged(t *testing.T) {
	items := strings.Split(strings.TrimSpace(linodeInterfaces), "\n")
	require.Len(t, items, 3)
	pages := []string{
		`{"data":[` + strings.TrimSuffix(strings.TrimSpace(items[0]), ",") + `],"page":1,"pages":2,"results":3}`,
		`{"data":[` + items[1] + items[2] + `],"page":2,"pages":2,"results":3}`,
	}
	var seen []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch strings.TrimPrefix(req.URL.Path, "/v4") {
		case "/linode/instances":
			_, _ = w.Write([]byte(page(linodeInterfaceInstance)))
		case "/networking/firewalls":
			_, _ = w.Write([]byte(linodeInterfaceFirewalls))
		case "/linode/instances/123/interfaces":
			p := req.URL.Query().Get("page")
			seen = append(seen, p)
			n, _ := strconv.Atoi(p)
			if n < 1 || n > len(pages) {
				t.Errorf("unexpected page %q", p)
				n = 1
			}
			_, _ = w.Write([]byte(pages[n-1]))
		default:
			t.Errorf("unexpected request: %s", req.URL.Path)
		}
	}))
	t.Cleanup(srv.Close)
	c, err := connection.NewLinodeConnection(0, &inventory.Asset{}, &inventory.Config{
		Options: map[string]string{connection.OPTION_TOKEN: "t", connection.OPTION_API_URL: srv.URL},
	})
	require.NoError(t, err)
	r, err := root(plugin.NewRuntime(c, nil, false, CreateResource, NewResource, GetData, SetData, nil))
	require.NoError(t, err)

	list := r.GetInstances()
	require.NoError(t, list.Error)
	ifaces := list.Data[0].(*mqlLinodeInstance).GetInterfaces()
	require.NoError(t, ifaces.Error)
	checkLinodeInterfaces(t, ifaces.Data)
	assert.Equal(t, []string{"1", "2"}, seen, "every page is read, once")
}

// Synthetic: a server that announces one more page with every answer; no
// target showed this.
func TestListLinodeInterfacesStuckPaging(t *testing.T) {
	n := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		n++
		w.Header().Set("Content-Type", "application/json")
		_, _ = fmt.Fprintf(w, `{"data":[{"id":%d}],"page":%d,"pages":%d}`, n, n, n+1)
	}))
	t.Cleanup(srv.Close)
	c, err := connection.NewLinodeConnection(0, &inventory.Asset{}, &inventory.Config{
		Options: map[string]string{connection.OPTION_TOKEN: "t", connection.OPTION_API_URL: srv.URL},
	})
	require.NoError(t, err)
	ifaces, err := listLinodeInterfaces(c.Client(), 1)
	require.NoError(t, err)
	assert.Len(t, ifaces, maxInterfacePages)
	assert.Equal(t, maxInterfacePages, n, "the walk stops at the page limit")
}

// interfaceListServer answers every request with what answer gives for the
// requested page, and counts the requests.
func interfaceListServer(t *testing.T, answer func(page int) string) (*linodego.Client, *int) {
	t.Helper()
	n := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		n++
		page, _ := strconv.Atoi(req.URL.Query().Get("page"))
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(answer(page)))
	}))
	t.Cleanup(srv.Close)
	c, err := connection.NewLinodeConnection(0, &inventory.Asset{}, &inventory.Config{
		Options: map[string]string{connection.OPTION_TOKEN: "t", connection.OPTION_API_URL: srv.URL},
	})
	require.NoError(t, err)
	return c.Client(), &n
}

func interfaceIDs(ifaces []linodego.LinodeInterface) []int {
	out := []int{}
	for _, i := range ifaces {
		out = append(out, i.ID)
	}
	return out
}

// Synthetic: an answer that carries the list under both keys and announces
// a second page; no target showed this.
func TestListLinodeInterfacesBothKeys(t *testing.T) {
	client, n := interfaceListServer(t, func(int) string {
		return `{"interfaces":[{"id":1},{"id":2}],"data":[{"id":1},{"id":2}],"page":1,"pages":2}`
	})
	ifaces, err := listLinodeInterfaces(client, 1)
	require.NoError(t, err)
	assert.Equal(t, []int{1, 2}, interfaceIDs(ifaces), "the list is not read twice from one answer")
	assert.Equal(t, 1, *n, "an answer with the interfaces key is the whole list")
}

// Synthetic: an empty list under the interfaces key; no target showed this.
func TestListLinodeInterfacesEmpty(t *testing.T) {
	client, n := interfaceListServer(t, func(int) string { return `{"interfaces":[]}` })
	ifaces, err := listLinodeInterfaces(client, 1)
	require.NoError(t, err)
	assert.Empty(t, ifaces)
	assert.Equal(t, 1, *n)
}

// Synthetic: a paged answer that does not say how many pages there are; no
// target showed this.
func TestListLinodeInterfacesNoPageCount(t *testing.T) {
	client, n := interfaceListServer(t, func(page int) string {
		if page == 1 {
			return `{"data":[{"id":1},{"id":2}],"page":1}`
		}
		return `{"data":[],"page":` + strconv.Itoa(page) + `}`
	})
	ifaces, err := listLinodeInterfaces(client, 1)
	require.NoError(t, err)
	assert.Equal(t, []int{1, 2}, interfaceIDs(ifaces))
	assert.Equal(t, 2, *n, "the walk ends at the first page without items")
}

// Synthetic: a token without linodes:read_only on the interface list.
func TestInstanceInterfacesRefused(t *testing.T) {
	r, _ := testRoot(t, apiRoutes{
		"/linode/instances":                page(linodeInterfaceInstance),
		"/linode/instances/123/interfaces": `!403 {"errors":[{"reason":"Unauthorized"}]}`,
	})
	list := r.GetInstances()
	require.NoError(t, list.Error)
	ifaces := list.Data[0].(*mqlLinodeInstance).GetInterfaces()
	require.Error(t, ifaces.Error)
	assert.Equal(t, llx.ErrorKind_ERROR_KIND_FORBIDDEN, llx.KindOf(ifaces.Error))
	var lerr *llx.Error
	require.True(t, errors.As(ifaces.Error, &lerr))
	assert.Equal(t, []string{"linodes:read_only"}, lerr.Permissions)
}

// Synthetic: two configuration profiles shaped after
// https://techdocs.akamai.com/linode-api/reference/get-linode-configs, the
// booted one with a public, a VPC and a VLAN interface.
func TestInstanceConfigInterfaces(t *testing.T) {
	r, calls := testRoot(t, apiRoutes{
		"/linode/instances": page(`{"id":123,"label":"old","region":"us-east","type":"g6-nanode-1","status":"running","interface_generation":"legacy_config"}`),
		"/linode/instances/123/configs": page(
			`{"id":500,"label":"boot","interfaces":[
				{"id":101,"active":true,"primary":true,"purpose":"public","label":null,"ipam_address":null,"vpc_id":null,"subnet_id":null,"ipv4":null,"ip_ranges":null},
				{"id":102,"active":true,"primary":false,"purpose":"vpc","label":null,"ipam_address":null,"vpc_id":111,"subnet_id":101,"ipv4":{"vpc":"10.0.0.2","nat_1_1":"203.0.113.2"},"ip_ranges":["10.0.0.64/26"]},
				{"id":103,"active":true,"primary":false,"purpose":"vlan","label":"vlan-1","ipam_address":"10.0.0.1/24","vpc_id":null,"subnet_id":null,"ipv4":null,"ip_ranges":[]}
			]}`,
			`{"id":501,"label":"rescue","interfaces":[
				{"id":104,"active":false,"primary":false,"purpose":"vpc","vpc_id":111,"subnet_id":101,"ipv4":{"vpc":"10.0.0.3","nat_1_1":null},"ip_ranges":[]}
			]}`,
		),
		// A firewall on a Linode interface whose id equals a config
		// interface id of this instance.
		"/networking/firewalls": page(`{"id":9,"label":"fw","status":"enabled","rules":{},"entities":[{"id":102,"type":"linode_interface","parent_entity":{"id":77,"type":"linode"}}]}`),
	})
	list := r.GetInstances()
	require.NoError(t, list.Error)
	ifaces := list.Data[0].(*mqlLinodeInstance).GetInterfaces()
	require.NoError(t, ifaces.Error)
	require.Len(t, ifaces.Data, 4)

	pub := ifaces.Data[0].(*mqlLinodeInstanceInterface)
	assert.Equal(t, "legacy_config", pub.Generation.Data)
	assert.Equal(t, int64(500), pub.ConfigId.Data)
	assert.Equal(t, "public", pub.Purpose.Data)
	assert.True(t, pub.Active.Data)
	assert.True(t, pub.Primary.Data)
	assert.True(t, pub.MacAddress.IsNull())
	assert.Empty(t, pub.Ipv4Addresses.Data)
	assert.Empty(t, pub.IpRanges.Data, "a null range list is an empty list")
	assert.Zero(t, pub.cacheVpcId, "a null VPC id is kept as zero")
	assert.Zero(t, pub.cacheSubnetId)

	vpc := ifaces.Data[1].(*mqlLinodeInstanceInterface)
	assert.Equal(t, "vpc", vpc.Purpose.Data)
	assert.Equal(t, 111, vpc.cacheVpcId)
	assert.Equal(t, 101, vpc.cacheSubnetId)
	assert.Equal(t, []any{"10.0.0.2"}, vpc.Ipv4Addresses.Data)
	assert.Equal(t, []any{"203.0.113.2"}, vpc.Nat1To1Addresses.Data)
	assert.Equal(t, []any{"10.0.0.64/26"}, vpc.IpRanges.Data)
	assert.True(t, vpc.VlanLabel.IsNull())
	fws := vpc.GetFirewalls()
	require.NoError(t, fws.Error)
	assert.Empty(t, fws.Data, "a Linode interface with the same id is another device")

	vlan := ifaces.Data[2].(*mqlLinodeInstanceInterface)
	assert.Equal(t, "vlan", vlan.Purpose.Data)
	assert.Equal(t, "vlan-1", vlan.VlanLabel.Data)
	assert.Equal(t, "10.0.0.1/24", vlan.IpamAddress.Data)

	rescue := ifaces.Data[3].(*mqlLinodeInstanceInterface)
	assert.Equal(t, int64(501), rescue.ConfigId.Data)
	assert.False(t, rescue.Active.Data)
	assert.Equal(t, []any{"10.0.0.3"}, rescue.Ipv4Addresses.Data)
	assert.Empty(t, rescue.Nat1To1Addresses.Data)
	assert.NotEqual(t, vpc.MqlID(), rescue.MqlID())

	assert.Equal(t, 0, calls.get("/linode/instances/123/interfaces"))
}
