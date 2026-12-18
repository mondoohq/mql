// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"strings"

	"go.mondoo.com/mql/llx"
)

// tribool is a three-valued truth value: a fact that was read to be true, a
// fact that was read to be false, or a fact that could not be read. Exposure
// combines several reads, and a read that failed to resolve must not decide the
// verdict in either direction.
type tribool int

const (
	triFalse tribool = iota
	triUnknown
	triTrue
)

func triFromBool(b bool) tribool {
	if b {
		return triTrue
	}
	return triFalse
}

// and is the three-valued conjunction: false when either side is false, unknown
// when neither is false and either is unknown, true otherwise.
func (t tribool) and(o tribool) tribool {
	if t == triFalse || o == triFalse {
		return triFalse
	}
	if t == triUnknown || o == triUnknown {
		return triUnknown
	}
	return triTrue
}

// or is the three-valued disjunction: true when either side is true, unknown
// when neither is true and either is unknown, false otherwise.
func (t tribool) or(o tribool) tribool {
	if t == triTrue || o == triTrue {
		return triTrue
	}
	if t == triUnknown || o == triUnknown {
		return triUnknown
	}
	return triFalse
}

// rawData returns the value as a nullable boolean.
func (t tribool) rawData() *llx.RawData {
	if t == triUnknown {
		return llx.NilData
	}
	return llx.BoolData(t == triTrue)
}

// internetGatewayIdPrefix identifies an internet gateway in a route's
// polymorphic gatewayId. Egress-only internet gateways use "eigw-" and are
// deliberately not matched: they carry outbound IPv6 traffic only, so a subnet
// whose default route points at one is not reachable from the internet.
const internetGatewayIdPrefix = "igw-"

// The two halves of the split default, per address family. A pair of them
// covers the whole address space between them and carries traffic with no more
// specific match, exactly as a default route does, because either half is more
// specific than the /0 it is deployed to override. Appliance vendors and VPN
// setups use the pair for precisely that reason, so a route table that has one
// usually has no /0 at all.
const (
	splitDefaultIpv4LowerHalf = "0.0.0.0/1"
	splitDefaultIpv4UpperHalf = "128.0.0.0/1"
	splitDefaultIpv6LowerHalf = "::/1"
	splitDefaultIpv6UpperHalf = "8000::/1"
)

// internetRoute is one active route reduced to what reachability depends on:
// where it sends traffic, and which destinations it sends there.
type internetRoute struct {
	ipv4Cidr  string
	ipv6Cidr  string
	gatewayId string
}

// routesReachInternet reports whether a set of active routes sends
// unmatched traffic to an internet gateway, by a default route or by both
// halves of a split default, for either address family. Only routes that
// already point at an internet gateway are considered, so two halves pointing
// at different targets do not combine into one.
func routesReachInternet(routes []internetRoute) bool {
	ipv4, ipv6 := routesReachInternetByFamily(routes)
	return ipv4 || ipv6
}

// routesReachInternetByFamily is routesReachInternet per address family. A
// subnet with a default IPv4 route to an internet gateway and no IPv6 route to
// one is public for IPv4 traffic only: an IPv6 packet from the internet has no
// route back through the gateway.
func routesReachInternetByFamily(routes []internetRoute) (ipv4 bool, ipv6 bool) {
	var ipv4Lower, ipv4Upper, ipv6Lower, ipv6Upper bool

	for _, route := range routes {
		if !hasInternetGatewayPrefix(route.gatewayId) {
			continue
		}
		if route.ipv4Cidr == "0.0.0.0/0" {
			ipv4 = true
		}
		if route.ipv6Cidr == "::/0" {
			ipv6 = true
		}
		switch route.ipv4Cidr {
		case splitDefaultIpv4LowerHalf:
			ipv4Lower = true
		case splitDefaultIpv4UpperHalf:
			ipv4Upper = true
		}
		switch route.ipv6Cidr {
		case splitDefaultIpv6LowerHalf:
			ipv6Lower = true
		case splitDefaultIpv6UpperHalf:
			ipv6Upper = true
		}
	}

	return ipv4 || (ipv4Lower && ipv4Upper), ipv6 || (ipv6Lower && ipv6Upper)
}

// hasInternetGatewayPrefix reports whether a route's polymorphic gatewayId names
// an internet gateway. An egress-only internet gateway ("eigw-") does not match:
// its ID does not carry the "igw-" prefix, and it only carries outbound traffic.
func hasInternetGatewayPrefix(gatewayId string) bool {
	return strings.HasPrefix(gatewayId, internetGatewayIdPrefix)
}

// blockModeStopsIngress reports whether a subnet's internet gateway block mode
// prevents inbound internet traffic. Both block-bidirectional and block-ingress
// stop traffic arriving from an internet gateway; only "off" (and an empty
// value, for a subnet the API reported no mode for) leaves it flowing.
func blockModeStopsIngress(mode string) bool {
	return mode == "block-bidirectional" || mode == "block-ingress"
}

// isPublic reports whether the subnet is a public subnet: one whose effective
// route table sends unmatched traffic to an internet gateway, by a default
// route or by both halves of a split default.
//
// The route table comes from routeTable(), which already resolves the subnet's
// explicit association and falls back to the VPC main route table, so this
// matches what AWS actually applies to traffic. A blackholed route is skipped:
// it matches traffic and then discards it, which is the opposite of reachable.
func (a *mqlAwsVpcSubnet) isPublic() (bool, error) {
	ipv4, ipv6, err := subnetInternetIngress(a)
	if err != nil {
		return false, err
	}
	return ipv4.or(ipv6) == triTrue, nil
}

// subnetInternetIngress reports, per address family, whether inbound internet
// traffic can reach the subnet through an internet gateway. The result is
// unknown when the subnet's route table could not be resolved, because a
// missing route table is not evidence that no route exists.
func subnetInternetIngress(a *mqlAwsVpcSubnet) (ipv4 tribool, ipv6 tribool, err error) {
	blockMode := a.GetInternetGatewayBlockMode()
	if blockMode.Error != nil {
		return triFalse, triFalse, blockMode.Error
	}
	if blockModeStopsIngress(blockMode.Data) {
		return triFalse, triFalse, nil
	}

	routeTable := a.GetRouteTable()
	if routeTable.Error != nil {
		return triFalse, triFalse, routeTable.Error
	}
	if routeTable.Data == nil {
		return triUnknown, triUnknown, nil
	}

	routes := routeTable.Data.GetRouteEntries()
	if routes.Error != nil {
		return triFalse, triFalse, routes.Error
	}

	active := make([]internetRoute, 0, len(routes.Data))
	for _, r := range routes.Data {
		route, ok := r.(*mqlAwsVpcRoutetableRoute)
		if !ok {
			continue
		}
		state := route.GetState()
		if state.Error != nil {
			return triFalse, triFalse, state.Error
		}
		if !strings.EqualFold(state.Data, "active") {
			continue
		}

		ipv4 := route.GetDestinationCidrBlock()
		if ipv4.Error != nil {
			return triFalse, triFalse, ipv4.Error
		}
		ipv6 := route.GetDestinationIpv6CidrBlock()
		if ipv6.Error != nil {
			return triFalse, triFalse, ipv6.Error
		}
		gatewayId := route.GetGatewayId()
		if gatewayId.Error != nil {
			return triFalse, triFalse, gatewayId.Error
		}

		active = append(active, internetRoute{
			ipv4Cidr:  ipv4.Data,
			ipv6Cidr:  ipv6.Data,
			gatewayId: gatewayId.Data,
		})
	}

	v4, v6 := routesReachInternetByFamily(active)
	return triFromBool(v4), triFromBool(v6), nil
}
