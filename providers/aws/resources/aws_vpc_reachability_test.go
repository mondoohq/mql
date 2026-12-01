// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"testing"

	ec2types "github.com/aws/aws-sdk-go-v2/service/ec2/types"
	"github.com/stretchr/testify/assert"
)

func TestBlockModeStopsIngress(t *testing.T) {
	assert.True(t, blockModeStopsIngress(string(ec2types.InternetGatewayBlockModeBlockBidirectional)))
	assert.True(t, blockModeStopsIngress(string(ec2types.InternetGatewayBlockModeBlockIngress)))

	assert.False(t, blockModeStopsIngress(string(ec2types.InternetGatewayBlockModeOff)))
	// A subnet the API reported no mode for is not blocking anything.
	assert.False(t, blockModeStopsIngress(""))
}

// TestInternetGatewayIdPrefix pins the distinction isPublic depends on: an
// egress-only internet gateway carries outbound IPv6 traffic only, so its ID
// must not satisfy the internet gateway prefix check.
func TestInternetGatewayIdPrefix(t *testing.T) {
	assert.True(t, hasInternetGatewayPrefix("igw-0123456789abcdef0"))
	assert.False(t, hasInternetGatewayPrefix("eigw-0123456789abcdef0"))
	assert.False(t, hasInternetGatewayPrefix("vgw-0123456789abcdef0"))
	assert.False(t, hasInternetGatewayPrefix("local"))
	assert.False(t, hasInternetGatewayPrefix(""))
}

// TestRoutesReachInternet covers the route-set decision isPublic delegates to.
// The split default (0.0.0.0/1 plus 128.0.0.0/1) covers every address between
// its two halves and carries traffic with no more specific match exactly as a
// 0.0.0.0/0 route does, so a subnet behind one is public. Only matching the
// literal default read those subnets as private.
func TestRoutesReachInternet(t *testing.T) {
	const igw = "igw-0123456789abcdef0"

	tests := []struct {
		name     string
		routes   []internetRoute
		expected bool
	}{
		{
			name:     "no routes",
			routes:   nil,
			expected: false,
		},
		{
			name:     "default route to an internet gateway",
			routes:   []internetRoute{{ipv4Cidr: "0.0.0.0/0", gatewayId: igw}},
			expected: true,
		},
		{
			name: "only local and more specific routes",
			routes: []internetRoute{
				{ipv4Cidr: "10.0.0.0/16", gatewayId: "local"},
				{ipv4Cidr: "192.168.0.0/16", gatewayId: igw},
			},
			expected: false,
		},
		{
			name: "split default to an internet gateway",
			routes: []internetRoute{
				{ipv4Cidr: "0.0.0.0/1", gatewayId: igw},
				{ipv4Cidr: "128.0.0.0/1", gatewayId: igw},
			},
			expected: true,
		},
		{
			name: "split default alongside local",
			routes: []internetRoute{
				{ipv4Cidr: "10.0.0.0/16", gatewayId: "local"},
				{ipv4Cidr: "128.0.0.0/1", gatewayId: igw},
				{ipv4Cidr: "0.0.0.0/1", gatewayId: igw},
			},
			expected: true,
		},
		{
			// One half alone leaves the other half of the address space
			// unrouted, so it does not carry unmatched traffic.
			name:     "only the lower half",
			routes:   []internetRoute{{ipv4Cidr: "0.0.0.0/1", gatewayId: igw}},
			expected: false,
		},
		{
			name:     "only the upper half",
			routes:   []internetRoute{{ipv4Cidr: "128.0.0.0/1", gatewayId: igw}},
			expected: false,
		},
		{
			// Two halves that go to different targets are not one path to the
			// internet, so they must not combine.
			name: "halves pointing at different targets",
			routes: []internetRoute{
				{ipv4Cidr: "0.0.0.0/1", gatewayId: igw},
				{ipv4Cidr: "128.0.0.0/1", gatewayId: "vgw-0123456789abcdef0"},
			},
			expected: false,
		},
		{
			// An egress-only gateway carries outbound IPv6 only, so neither a
			// default route nor a split default through one is reachable.
			name: "split default to an egress-only gateway",
			routes: []internetRoute{
				{ipv4Cidr: "0.0.0.0/1", gatewayId: "eigw-0123456789abcdef0"},
				{ipv4Cidr: "128.0.0.0/1", gatewayId: "eigw-0123456789abcdef0"},
			},
			expected: false,
		},
		{
			name: "ipv6 split default to an internet gateway",
			routes: []internetRoute{
				{ipv6Cidr: "::/1", gatewayId: igw},
				{ipv6Cidr: "8000::/1", gatewayId: igw},
			},
			expected: true,
		},
		{
			name:     "ipv6 default route to an internet gateway",
			routes:   []internetRoute{{ipv6Cidr: "::/0", gatewayId: igw}},
			expected: true,
		},
		{
			// Halves from different address families cover neither space.
			name: "one half from each address family",
			routes: []internetRoute{
				{ipv4Cidr: "0.0.0.0/1", gatewayId: igw},
				{ipv6Cidr: "8000::/1", gatewayId: igw},
			},
			expected: false,
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			assert.Equal(t, test.expected, routesReachInternet(test.routes))
		})
	}
}

// TestRoutesReachInternetByFamily covers the per-family decision behind an
// instance's exposure: only an active default route (or a split default) to an
// internet gateway makes the subnet public, and only for its own family.
func TestRoutesReachInternetByFamily(t *testing.T) {
	const igw = "igw-0123456789abcdef0"

	tests := []struct {
		name     string
		routes   []internetRoute
		wantIpv4 bool
		wantIpv6 bool
	}{
		{
			// Synthetic: the IPv4 default route to an internet gateway.
			name:     "ipv4 default route to an internet gateway",
			routes:   []internetRoute{{ipv4Cidr: "10.0.0.0/16", gatewayId: "local"}, {ipv4Cidr: "0.0.0.0/0", gatewayId: igw}},
			wantIpv4: true,
		},
		{
			// Synthetic: the IPv6 default route; IPv4 has no route out.
			name:     "ipv6 default route to an internet gateway",
			routes:   []internetRoute{{ipv6Cidr: "::/0", gatewayId: igw}},
			wantIpv6: true,
		},
		{
			// Synthetic: a route to one public prefix through an internet gateway
			// does not carry traffic from the rest of the internet.
			name:   "specific prefix through an internet gateway",
			routes: []internetRoute{{ipv4Cidr: "198.51.100.0/24", gatewayId: igw}},
		},
		{
			// Synthetic: a route to a managed prefix list has neither CIDR set.
			name:   "prefix list destination through an internet gateway",
			routes: []internetRoute{{gatewayId: igw}},
		},
		{
			// Synthetic: a private subnet whose default route goes to a NAT gateway.
			// The route's target is reported as natGatewayId, so gatewayId is empty.
			name:   "default route to a NAT gateway only",
			routes: []internetRoute{{ipv4Cidr: "0.0.0.0/0"}},
		},
		{
			// Synthetic: an egress-only internet gateway carries no inbound traffic.
			name:   "ipv6 default route to an egress-only internet gateway",
			routes: []internetRoute{{ipv6Cidr: "::/0", gatewayId: "eigw-0123456789abcdef0"}},
		},
		{
			// Synthetic: the split default counts per family.
			name: "ipv4 split default",
			routes: []internetRoute{
				{ipv4Cidr: "0.0.0.0/1", gatewayId: igw},
				{ipv4Cidr: "128.0.0.0/1", gatewayId: igw},
			},
			wantIpv4: true,
		},
		{
			// Synthetic: both families routed.
			name: "dual stack",
			routes: []internetRoute{
				{ipv4Cidr: "0.0.0.0/0", gatewayId: igw},
				{ipv6Cidr: "::/0", gatewayId: igw},
			},
			wantIpv4: true,
			wantIpv6: true,
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			ipv4, ipv6 := routesReachInternetByFamily(test.routes)
			assert.Equal(t, test.wantIpv4, ipv4, "ipv4")
			assert.Equal(t, test.wantIpv6, ipv6, "ipv6")
		})
	}
}

func TestTribool(t *testing.T) {
	values := []tribool{triFalse, triUnknown, triTrue}
	// Synthetic: the full truth tables of Kleene's three-valued logic.
	wantAnd := [3][3]tribool{
		{triFalse, triFalse, triFalse},
		{triFalse, triUnknown, triUnknown},
		{triFalse, triUnknown, triTrue},
	}
	wantOr := [3][3]tribool{
		{triFalse, triUnknown, triTrue},
		{triUnknown, triUnknown, triTrue},
		{triTrue, triTrue, triTrue},
	}
	for i, a := range values {
		for j, b := range values {
			assert.Equal(t, wantAnd[i][j], a.and(b), "and(%d, %d)", a, b)
			assert.Equal(t, wantOr[i][j], a.or(b), "or(%d, %d)", a, b)
		}
	}

	assert.Nil(t, triUnknown.rawData().Value)
	assert.Equal(t, true, triTrue.rawData().Value)
	assert.Equal(t, false, triFalse.rawData().Value)
}
