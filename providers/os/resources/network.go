// Copyright Mondoo, Inc. 2024, 2027
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"cmp"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"sync"

	"github.com/rs/zerolog/log"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers-sdk/v1/util/convert"
	"go.mondoo.com/mql/providers/os/connection/shared"
	"go.mondoo.com/mql/providers/os/id/machineid"
	"go.mondoo.com/mql/providers/os/id/networki"
	"go.mondoo.com/mql/providers/os/resources/networkinterface"
	"go.mondoo.com/mql/types"
)

type mqlNetworkInternal struct {
	detectOnce sync.Once
	detected   []networki.Interface
	detectErr  error

	linksOnce sync.Once
	links     map[string]networki.Link
	linksErr  error
}

// errNoRunningNetwork answers the network fields of an asset that is a
// filesystem with no running system behind it, see hasNoRunningSystem.
var errNoRunningNetwork = llx.NotApplicable(errors.New("the network needs a running system, and this asset is a filesystem without one"))

// detectInterfaces runs interface detection once for interfaces and routes.
func (c *mqlNetwork) detectInterfaces() ([]networki.Interface, error) {
	c.detectOnce.Do(func() {
		conn := c.MqlRuntime.Connection.(shared.Connection)
		c.detected, c.detectErr = networki.Interfaces(conn, conn.Asset().Platform)
	})
	return c.detected, c.detectErr
}

// noRunningNetwork answers a network field that v13 read as null when
// detection failed, for an asset without a running system.
func noRunningNetwork(field *plugin.TValue[[]any]) ([]any, error) {
	if !plugin.StructuredErrors() {
		*field = plugin.TValue[[]any]{State: plugin.StateIsSet | plugin.StateIsNull}
		return nil, nil
	}
	return nil, errNoRunningNetwork
}

// interfaceMAC is an interface's hardware address. One the system withheld
// is a refusal: an error with structured errors, null before them.
func interfaceMAC(iface networki.Interface) *llx.RawData {
	if iface.MACErr != nil {
		return withheldString(iface.MACErr)
	}
	return llx.StringData(iface.MACAddress)
}

// interfaceVendor is derived from the hardware address, so it is unknown
// whenever the address is.
func interfaceVendor(iface networki.Interface) *llx.RawData {
	if iface.MACErr != nil {
		return withheldString(iface.MACErr)
	}
	return llx.StringData(iface.Vendor)
}

func withheldString(err error) *llx.RawData {
	if !plugin.StructuredErrors() {
		return llx.NilData
	}
	return &llx.RawData{Type: types.String, Error: llx.Forbidden(err)}
}

// ipAddressID identifies an address by the interface it is on. The address
// alone does not: a bond and its VLANs carry the same link-local one, and
// interfaces in different VRFs can share any.
func ipAddressID(iface string, address networki.IPAddress) string {
	return iface + "/" + address.IP.String()
}

// routeID identifies a route. The table belongs in it: a host with VRFs holds
// the same prefix in several tables, and those routes are not the same route.
// So does the metric: a laptop on both cable and Wi-Fi, or a host with a
// backup route, holds the same route twice with different metrics.
func routeID(route networkinterface.Route) string {
	id := route.Destination + "/" + route.Gateway + "/" + route.Interface
	if route.Table != "" {
		id += "/" + route.Table
	}
	if route.Metric != 0 {
		id += "/" + strconv.FormatInt(route.Metric, 10)
	}
	return id
}

func (c *mqlNetwork) interfaces() ([]any, error) {
	log.Debug().Msg("os.network> interfaces")

	if hasNoRunningSystem(c.MqlRuntime.Connection.(shared.Connection)) {
		return noRunningNetwork(&c.Interfaces)
	}

	interfaces, err := c.detectInterfaces()
	if err != nil {
		log.Error().Err(err).Msg("unable to detect network interfaces")
		c.Interfaces = plugin.TValue[[]any]{State: plugin.StateIsSet | plugin.StateIsNull}
		return nil, nil
	}

	var resources []any
	if interfaces != nil {
		var resource plugin.Resource
		for _, neti := range interfaces {
			log.Debug().Interface("interface", neti).Msg("os.network> adding interface")

			ipaddresses := []any{}
			for _, ipaddress := range neti.IPAddresses {
				resource, err = NewResource(c.MqlRuntime, "ipAddress", map[string]*llx.RawData{
					"__id":      llx.StringData(ipAddressID(neti.Name, ipaddress)),
					"ip":        llx.IPData(llx.ParseIP(ipaddress.IP.String())),
					"cidr":      llx.IPData(llx.ParseIP(ipaddress.CIDR)),
					"broadcast": llx.IPData(llx.ParseIP(ipaddress.Broadcast)),
					"gateway":   llx.IPData(llx.ParseIP(ipaddress.Gateway)),
					"subnet":    llx.IPData(llx.ParseIP(ipaddress.Subnet)),
				})
				if err != nil { // non-critical error
					log.Error().Err(err).Msg("unable to create ipaddress resource")
					continue
				}
				ipaddresses = append(ipaddresses, resource)
			}

			resource, err = NewResource(c.MqlRuntime, "networkInterface", map[string]*llx.RawData{
				"__id":        llx.StringData(neti.Name + "/" + neti.MACAddress),
				"name":        llx.StringData(neti.Name),
				"displayName": llx.StringData(neti.DisplayName),
				"mac":         interfaceMAC(neti),
				"mtu":         llx.IntData(neti.MTU),
				"active":      llx.BoolDataPtr(neti.Active),
				"virtual":     llx.BoolDataPtr(neti.Virtual),
				"vendor":      interfaceVendor(neti),
				"flags":       llx.ArrayData(convert.SliceAnyToInterface(neti.Flags), types.String),
				"ips":         llx.ArrayData(ipaddresses, types.Resource("ipAddress")),
			})
			if err != nil {
				return resources, nil
			}
			resources = append(resources, resource)
		}
	}
	return resources, nil
}

// ipsByVersion collects all IP addresses from all interfaces matching the given IP version (4 or 6).
func (c *mqlNetwork) ipsByVersion(version uint8) ([]any, error) {
	interfaces := c.GetInterfaces()
	if interfaces.Error != nil {
		return nil, interfaces.Error
	}

	var result []any
	for _, ifaceRes := range interfaces.Data {
		iface, ok := ifaceRes.(*mqlNetworkInterface)
		if !ok {
			continue
		}
		ips := iface.GetIps()
		if ips.Error != nil {
			continue
		}
		for _, ipRes := range ips.Data {
			ipAddr, ok := ipRes.(*mqlIpAddress)
			if !ok {
				continue
			}
			ip := ipAddr.GetIp()
			if ip.Error != nil {
				continue
			}
			if ip.Data.Version == version {
				result = append(result, ip.Data)
			}
		}
	}
	return result, nil
}

func (c *mqlNetwork) ipv4() ([]any, error) {
	return c.ipsByVersion(4)
}

func (c *mqlNetwork) ipv6() ([]any, error) {
	return c.ipsByVersion(6)
}

// primaryIPByDefaultRoute finds the first routable IP of the given version on
// an interface carrying the default route for that version.
//
// Link-local addresses are skipped. A primary address is something to reach the
// host at, and a link-local one is neither routable nor unique -- awdl0 and
// llw0 on a Mac carry the same fe80 address, so it identifies neither the host
// nor an interface -- and it cannot be used at all without a scope the field
// does not carry.
//
// The skip is what makes the answer usable on macOS, where the only IPv6
// default routes on a host with any VPN client are interface-scoped routes via
// fe80:: on utun tunnels, and those tunnels carry nothing but their own
// link-local. This returned that address as the host's primary IPv6 while a
// global one sat on en0. Where no routable address remains the field reads
// null, which is the answer a host with no default route already gets.
func (c *mqlNetwork) primaryIPByDefaultRoute(version uint8, defaultDests []string) (llx.RawIP, error) {
	ip, _, err := c.findPrimaryIP(version, defaultDests)
	return ip, err
}

// findPrimaryIP is primaryIPByDefaultRoute's search. It also returns the
// address resource when the search found the address on an interface, so the
// ipAddress resource can hand that one back rather than build a second one for
// the same address. The resource is nil when the route itself named a source address
// that its interface does not report, and the address is unset where no routable one remains.
func (c *mqlNetwork) findPrimaryIP(version uint8, defaultDests []string) (llx.RawIP, *mqlIpAddress, error) {
	routes := c.GetRoutes()
	if routes.Error != nil {
		return llx.RawIP{}, nil, routes.Error
	}

	defaults := routes.Data.GetDefaults()
	if defaults.Error != nil {
		return llx.RawIP{}, nil, defaults.Error
	}

	destSet := make(map[string]bool, len(defaultDests))
	for _, d := range defaultDests {
		destSet[d] = true
	}

	candidates := []*mqlNetworkRoute{}
	for _, routeRes := range defaults.Data {
		route, ok := routeRes.(*mqlNetworkRoute)
		if !ok || !destSet[route.Destination.Data] {
			continue
		}
		candidates = append(candidates, route)
	}
	slices.SortStableFunc(candidates, func(a, b *mqlNetworkRoute) int {
		return compareDefaultRoutes(a.Table.Data, a.Metric.Data, b.Table.Data, b.Metric.Data)
	})

	for _, route := range candidates {
		// The address the route itself says traffic leaves from. It need not
		// be on the interface: a host routing with BGP sends from its loopback.
		if src := llx.ParseIP(route.Source.Data); isPrimaryIPCandidate(src, version) {
			// Several interfaces can carry the same address; the one the
			// route uses has the matching gateway and subnet.
			if iface := route.GetIface(); iface.Error == nil {
				return src, interfaceIPAddress(iface.Data, src), nil
			}
			return src, nil, nil
		}

		iface := route.GetIface()
		if iface.Error != nil || iface.Data == nil {
			continue
		}

		ips := iface.Data.GetIps()
		if ips.Error != nil {
			continue
		}

		for _, ipRes := range ips.Data {
			ipAddr, ok := ipRes.(*mqlIpAddress)
			if !ok {
				continue
			}
			ip := ipAddr.GetIp()
			if ip.Error != nil {
				continue
			}
			if !isPrimaryIPCandidate(ip.Data, version) {
				continue
			}
			return ip.Data, ipAddr, nil
		}
	}

	return llx.RawIP{}, nil, nil
}

// interfaceIPAddress returns the resource of ip on iface, or nil when the
// interface does not report that address.
func interfaceIPAddress(iface *mqlNetworkInterface, ip llx.RawIP) *mqlIpAddress {
	if iface == nil {
		return nil
	}
	ips := iface.GetIps()
	if ips.Error != nil {
		return nil
	}
	for _, ipRes := range ips.Data {
		if addr, ok := ipRes.(*mqlIpAddress); ok && addr.Ip.Data.Equal(ip.IP) {
			return addr
		}
	}
	return nil
}

// ipAddressResource returns the address resource of the interface that carries
// ip. An address no interface reports has no network context to give, so its
// other fields are null.
func (c *mqlNetwork) ipAddressResource(ip llx.RawIP) (*mqlIpAddress, error) {
	interfaces := c.GetInterfaces()
	if interfaces.Error != nil {
		return nil, interfaces.Error
	}
	for _, ifaceRes := range interfaces.Data {
		iface, _ := ifaceRes.(*mqlNetworkInterface)
		if addr := interfaceIPAddress(iface, ip); addr != nil {
			return addr, nil
		}
	}

	// The ID differs from the plain address the cloud instance metadata uses
	// for its own ipAddress, which does have a subnet and a gateway.
	res, err := CreateResource(c.MqlRuntime, "ipAddress", map[string]*llx.RawData{
		"__id":      llx.StringData("route-source/" + ip.IP.String()),
		"ip":        llx.IPData(ip),
		"subnet":    llx.NilData,
		"cidr":      llx.NilData,
		"broadcast": llx.NilData,
		"gateway":   llx.NilData,
	})
	if err != nil {
		return nil, err
	}
	return res.(*mqlIpAddress), nil
}

// initIpAddress answers a bare `ipAddress` query with the address the host is
// reached at.
//
// The resource is otherwise only ever built with its values already supplied,
// by network.interfaces and by the cloud instance metadata. Reached on its own
// -- which the os.base.ipAddress alias invites -- it had nothing to resolve
// from, so every field came back null and the runtime logged "provider
// returned no data and no error for a field" five times over.
//
// The answer is the primary IPv4 address, or the primary IPv6 one on a host
// with no IPv4 default route, matching network.primaryIPv4 and primaryIPv6
// down to the link-local addresses those skip.
func initIpAddress(runtime *plugin.Runtime, args map[string]*llx.RawData) (map[string]*llx.RawData, plugin.Resource, error) {
	// The args-already-complete fast path: network.interfaces and the cloud
	// instance metadata both pass every field.
	if len(args) > 0 {
		return args, nil, nil
	}

	obj, err := CreateResource(runtime, "network", map[string]*llx.RawData{})
	if err != nil {
		return nil, nil, err
	}
	network, ok := obj.(*mqlNetwork)
	if !ok {
		return nil, nil, errors.New("cannot determine the network configuration of this system")
	}

	for _, candidate := range []struct {
		version uint8
		dests   []string
	}{
		{4, []string{"0.0.0.0/0", "0.0.0.0", "default"}},
		{6, []string{"::/0", "::"}},
	} {
		ip, res, err := network.findPrimaryIP(candidate.version, candidate.dests)
		if err != nil {
			return nil, nil, err
		}
		if ip.IP == nil {
			continue
		}
		if res == nil {
			if res, err = network.ipAddressResource(ip); err != nil {
				return nil, nil, err
			}
		}
		return nil, res, nil
	}

	// Falling through to an empty args map is what produced the null fields.
	// A host with no default route has no address to be reached at, and saying
	// so is the honest answer.
	return nil, nil, errors.New("this system has no routable IP address on a default route")
}

// compareDefaultRoutes orders default routes by which one the host uses. A
// route in another table (a VRF, or policy routing) comes after those of the
// main table, and within a table the lowest metric wins. The table is empty on
// sources that do not report one.
func compareDefaultRoutes(tableA string, metricA int64, tableB string, metricB int64) int {
	other := func(table string) int {
		if table == "" || table == "main" || table == "default" {
			return 0
		}
		return 1
	}
	if c := cmp.Compare(other(tableA), other(tableB)); c != 0 {
		return c
	}
	return cmp.Compare(metricA, metricB)
}

// isPrimaryIPCandidate reports whether an address can stand as the host's
// primary address of the given version.
//
// A link-local address cannot: fe80::/10 and 169.254.0.0/16 are what a host
// assigns itself for the local link, so neither is routable and neither
// answers "where is this host". fe80 is not even unique per host -- awdl0 and
// llw0 on a Mac carry the same one.
func isPrimaryIPCandidate(ip llx.RawIP, version uint8) bool {
	if ip.IP == nil || ip.Version != version {
		return false
	}
	return !ip.IsLinkLocalUnicast()
}

func (c *mqlNetwork) primaryIPv4() (llx.RawIP, error) {
	res, err := c.primaryIPByDefaultRoute(4, []string{"0.0.0.0/0", "0.0.0.0", "default"})
	if err != nil {
		return llx.RawIP{}, err
	}
	if res.IP == nil {
		c.PrimaryIPv4.State = plugin.StateIsNull | plugin.StateIsSet
	}
	return res, nil
}

func (c *mqlNetwork) primaryIPv6() (llx.RawIP, error) {
	res, err := c.primaryIPByDefaultRoute(6, []string{"::/0", "::"})
	if err != nil {
		return llx.RawIP{}, err
	}
	if res.IP == nil {
		c.PrimaryIPv6.State = plugin.StateIsNull | plugin.StateIsSet
	}
	return res, nil
}

func (c *mqlNetwork) neighbors() ([]any, error) {
	log.Debug().Msg("os.network> neighbors")
	conn := c.MqlRuntime.Connection.(shared.Connection)
	if hasNoRunningSystem(conn) {
		return noRunningNetwork(&c.Neighbors)
	}
	platform := conn.Asset().Platform

	neighbors, err := networki.Neighbors(conn, platform)
	if err != nil && errors.Is(err, networki.ErrLinkLayerRedacted) {
		if plugin.StructuredErrors() {
			return nil, llx.Forbidden(err)
		}
		log.Warn().Msg(err.Error())
		c.Neighbors = plugin.TValue[[]any]{State: plugin.StateIsSet | plugin.StateIsNull}
		return nil, nil
	}
	if err != nil {
		log.Error().Err(err).Msg("unable to detect network neighbors")
		c.Neighbors = plugin.TValue[[]any]{State: plugin.StateIsSet | plugin.StateIsNull}
		return nil, nil
	}

	resources := make([]any, 0, len(neighbors))
	for _, nb := range neighbors {
		if nb.IP == "" {
			continue
		}
		resource, err := CreateResource(c.MqlRuntime, "networkNeighbor", map[string]*llx.RawData{
			"__id":      llx.StringData(nb.Interface + "/" + nb.IP),
			"ip":        llx.IPData(llx.ParseIP(nb.IP)),
			"mac":       llx.StringData(nb.MAC),
			"interface": llx.StringData(nb.Interface),
			"state":     llx.StringData(nb.State),
		})
		if err != nil {
			return nil, err
		}
		resources = append(resources, resource)
	}
	return resources, nil
}

func (c *mqlNetwork) routes() (*mqlNetworkRoutes, error) {
	log.Debug().Msg("os.network> routes")
	conn := c.MqlRuntime.Connection.(shared.Connection)
	if hasNoRunningSystem(conn) {
		return nil, errNoRunningNetwork
	}
	platform := conn.Asset().Platform

	routes, err := networkinterface.Routes(conn, platform)
	if err != nil {
		log.Error().Err(err).Msg("unable to detect network routes")
		return nil, err
	}

	interfaces, err := c.detectInterfaces()
	if err != nil {
		log.Error().Err(err).Msg("unable to get interfaces for routes")
		interfaces = []networki.Interface{}
	}

	routeResources := []any{}
	for _, route := range routes {
		var ifaceResource plugin.Resource
		// Matched with FindInterface rather than by exact name. `ip addr`
		// names a veth or a tunnel with the peer it is attached to -- eth0@if24
		// inside a container, gre0@NONE for the tunnel devices a stock kernel
		// carries -- while the routing table names it without. An exact-name
		// map therefore missed precisely the interface every route on the host
		// goes through, and route.iface read null for all of them while
		// resolving fine for lo, which has no peer suffix.
		//
		// FindInterface falls back to the base name for this reason, and
		// AddOrUpdateInterfaces already uses it to merge the detectors.
		if idx := networki.FindInterface(interfaces, networki.Interface{Name: route.Interface}); idx >= 0 {
			iface := interfaces[idx]
			ipaddresses := []any{}
			for _, ipaddress := range iface.IPAddresses {
				ipRes, err := NewResource(c.MqlRuntime, "ipAddress", map[string]*llx.RawData{
					"__id":      llx.StringData(ipAddressID(iface.Name, ipaddress)),
					"ip":        llx.IPData(llx.ParseIP(ipaddress.IP.String())),
					"cidr":      llx.IPData(llx.ParseIP(ipaddress.CIDR)),
					"broadcast": llx.IPData(llx.ParseIP(ipaddress.Broadcast)),
					"gateway":   llx.IPData(llx.ParseIP(ipaddress.Gateway)),
					"subnet":    llx.IPData(llx.ParseIP(ipaddress.Subnet)),
				})
				if err != nil {
					continue
				}
				ipaddresses = append(ipaddresses, ipRes)
			}

			ifaceResource, err = NewResource(c.MqlRuntime, "networkInterface", map[string]*llx.RawData{
				"__id":        llx.StringData(iface.Name + "/" + iface.MACAddress),
				"name":        llx.StringData(iface.Name),
				"displayName": llx.StringData(iface.DisplayName),
				"mac":         interfaceMAC(iface),
				"mtu":         llx.IntData(iface.MTU),
				"active":      llx.BoolDataPtr(iface.Active),
				"virtual":     llx.BoolDataPtr(iface.Virtual),
				"vendor":      interfaceVendor(iface),
				"flags":       llx.ArrayData(convert.SliceAnyToInterface(iface.Flags), types.String),
				"ips":         llx.ArrayData(ipaddresses, types.Resource("ipAddress")),
			})
			if err != nil {
				log.Debug().Err(err).Str("iface", route.Interface).Msg("unable to create networkInterface resource")
				return nil, err
			}
		}

		routeRes, err := NewResource(c.MqlRuntime, "networkRoute", map[string]*llx.RawData{
			"__id":        llx.StringData(routeID(route)),
			"destination": llx.StringData(route.Destination),
			"gateway":     llx.StringData(route.Gateway),
			"flags":       llx.ArrayData(convert.SliceAnyToInterface(route.Flags), types.String),
			"iface":       llx.ResourceData(ifaceResource, "networkInterface"),
			"table":       routeDetailData(route.Table),
			"protocol":    routeDetailData(route.Protocol),
			"scope":       routeDetailData(route.Scope),
			"metric":      llx.IntData(route.Metric),
			"source":      routeDetailData(route.Source),
			"type":        routeDetailData(route.Type),
			"device":      llx.StringData(route.Interface),
		})
		if err != nil {
			log.Debug().Err(err).Msg("unable to create networkRoute resource")
			return nil, err
		}
		routeResources = append(routeResources, routeRes)
	}

	machineID, err := machineid.MachineId(conn, platform)
	if err != nil || machineID == "" {
		// Fallback to asset MRN if machine ID is not available
		assetID := conn.Asset().GetMrn()
		if assetID == "" {
			assetID = "default"
		}
		machineID = assetID
	}

	routesRes, err := NewResource(c.MqlRuntime, "networkRoutes", map[string]*llx.RawData{
		"__id": llx.StringData(fmt.Sprintf("networkRoutes(%s)", machineID)),
		"list": llx.ArrayData(routeResources, types.Resource("networkRoute")),
	})
	if err != nil {
		return nil, err
	}

	return routesRes.(*mqlNetworkRoutes), nil
}

// routeDetailData returns null for a route detail the source did not report.
// Most route sources (the proc fs on Linux, netstat, Windows) report no
// protocol, scope, preferred source or type, and Linux reports no table for
// an IPv6 route read from the proc fs; an empty string there would read as a
// value that matches nothing.
func routeDetailData(s string) *llx.RawData {
	if s == "" {
		return llx.NilData
	}
	return llx.StringData(s)
}

func (c *mqlNetworkRoutes) list() ([]any, error) {
	return c.List.Data, c.List.Error
}

func (c *mqlNetworkRoutes) defaults() ([]any, error) {
	log.Debug().Msg("os.network.routes> defaults")

	// Get all routes from the list
	allRoutes := c.GetList()
	if allRoutes.Error != nil {
		return nil, allRoutes.Error
	}

	// Filter to only default routes
	var defaultRoutes []any
	for _, routeRes := range allRoutes.Data {
		route, ok := routeRes.(*mqlNetworkRoute)
		if !ok {
			continue
		}

		dest := route.GetDestination()
		if dest.Error != nil {
			continue
		}

		// Check if it's a default route
		destStr := dest.Data
		if destStr == "0.0.0.0/0" || destStr == "::/0" || destStr == "default" ||
			destStr == "0.0.0.0" || destStr == "::" {
			defaultRoutes = append(defaultRoutes, routeRes)
		}
	}

	return defaultRoutes, nil
}

func (c *mqlNetworkRoute) iface() (*mqlNetworkInterface, error) {
	return c.Iface.Data, c.Iface.Error
}
