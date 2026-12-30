// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	vpc "github.com/tencentcloud/tencentcloud-sdk-go/tencentcloud/vpc/v20170312"
)

func i64p(v int64) *int64 { return &v }

func TestRouteTableArgs(t *testing.T) {
	// Synthetic: the default route table of a VPC; no target showed this.
	main := true
	args := routeTableArgs("ap-guangzhou", &vpc.RouteTable{
		RouteTableId: strPtr("rtb-example1"), RouteTableName: strPtr("default"), Main: &main,
		CreatedTime: strPtr("2023-01-01 00:00:00"),
	})
	assert.Equal(t, "tencentcloud.vpc.routeTable/ap-guangzhou/rtb-example1", args["__id"].Value)
	assert.Equal(t, "default", args["name"].Value)
	assert.Equal(t, true, args["isDefault"].Value)
	// 00:00 China Standard Time is 16:00 UTC the day before.
	assert.Equal(t, time.Date(2022, 12, 31, 16, 0, 0, 0, time.UTC), *args["createdAt"].Value.(*time.Time))

	// Synthetic: a table without Main; whether it is the default is unknown,
	// not false.
	bare := routeTableArgs("ap-guangzhou", &vpc.RouteTable{RouteTableId: strPtr("rtb-example2")})
	assert.Nil(t, bare["isDefault"].Value)
	assert.Nil(t, bare["createdAt"].Value)
}

func TestRouteTableSubnetIDs(t *testing.T) {
	// Synthetic: a repeated association, a nil entry and an entry without a
	// subnet; no target showed this.
	ids := routeTableSubnetIDs(&vpc.RouteTable{AssociationSet: []*vpc.RouteTableAssociation{
		{SubnetId: strPtr("subnet-example1")},
		nil,
		{RouteTableId: strPtr("rtb-example1")},
		{SubnetId: strPtr("subnet-example2")},
		{SubnetId: strPtr("subnet-example1")},
	}})
	assert.Equal(t, []string{"subnet-example1", "subnet-example2"}, ids)

	// Synthetic: no associations.
	assert.Empty(t, routeTableSubnetIDs(&vpc.RouteTable{}))
}

func TestRouteArgs(t *testing.T) {
	// Synthetic: a default route to a NAT gateway; no target showed this.
	enabled := true
	nat := routeArgs("ap-guangzhou", "rtb-example1", 0, &vpc.Route{
		DestinationCidrBlock: strPtr("0.0.0.0/0"), GatewayType: strPtr("NAT"), GatewayId: strPtr("nat-example1"),
		RouteItemId: strPtr("rti-example1"), RouteDescription: strPtr("out"), Enabled: &enabled, RouteType: strPtr("USER"),
	})
	assert.Equal(t, "tencentcloud.vpc.routeTable.route/ap-guangzhou/rtb-example1/rti-example1", nat["__id"].Value)
	assert.Equal(t, "rti-example1", nat["routeItemId"].Value)
	assert.Equal(t, true, nat["isDefault"].Value)
	assert.Equal(t, "NAT", nat["gatewayType"].Value)
	assert.Equal(t, "nat-example1", nat["gatewayId"].Value)
	assert.Equal(t, true, nat["enabled"].Value)
	assert.Equal(t, "USER", nat["routeType"].Value)
	assert.Equal(t, "out", nat["description"].Value)
	assert.Nil(t, nat["destinationIpv6CidrBlock"].Value)

	// Synthetic: a disabled route to a peered range.
	disabled := false
	peer := routeArgs("ap-guangzhou", "rtb-example1", 1, &vpc.Route{
		DestinationCidrBlock: strPtr("10.1.0.0/16"), GatewayType: strPtr("PEERCONNECTION"), GatewayId: strPtr("pcx-example1"),
		RouteItemId: strPtr("rti-example2"), Enabled: &disabled,
	})
	assert.Equal(t, false, peer["isDefault"].Value)
	assert.Equal(t, false, peer["enabled"].Value)

	// Synthetic: an IPv6 default route.
	v6 := routeArgs("ap-guangzhou", "rtb-example1", 2, &vpc.Route{
		DestinationIpv6CidrBlock: strPtr("::/0"), RouteItemId: strPtr("rti-example3"),
	})
	assert.Equal(t, true, v6["isDefault"].Value)
	assert.Equal(t, "::/0", v6["destinationIpv6CidrBlock"].Value)
	assert.Nil(t, v6["enabled"].Value, "an unreported Enabled is null, not disabled")
}

func TestRouteArgsWithoutRouteItemID(t *testing.T) {
	// Synthetic: routes without RouteItemId fall back to their position, so
	// they never share an id, and the same route ID in two tables or regions
	// is two routes; no target showed this.
	a := routeArgs("ap-guangzhou", "rtb-example1", 0, &vpc.Route{DestinationCidrBlock: strPtr("10.1.0.0/16")})
	b := routeArgs("ap-guangzhou", "rtb-example1", 1, &vpc.Route{DestinationCidrBlock: strPtr("10.2.0.0/16")})
	assert.NotEqual(t, a["__id"].Value, b["__id"].Value)
	assert.Nil(t, a["routeItemId"].Value)

	item := &vpc.Route{RouteItemId: strPtr("rti-example1")}
	assert.NotEqual(t, routeArgs("ap-guangzhou", "rtb-example1", 0, item)["__id"].Value,
		routeArgs("ap-guangzhou", "rtb-example2", 0, item)["__id"].Value)
	assert.NotEqual(t, routeArgs("ap-guangzhou", "rtb-example1", 0, item)["__id"].Value,
		routeArgs("ap-singapore", "rtb-example1", 0, item)["__id"].Value)
}

func TestIsDefaultDestination(t *testing.T) {
	// Synthetic: every case; no target showed this.
	cases := []struct {
		name       string
		cidr, ipv6 string
		want       any
	}{
		{"IPv4 default", "0.0.0.0/0", "", true},
		{"IPv6 default", "", "::/0", true},
		{"padded IPv4 default", " 0.0.0.0/0 ", "", true},
		{"private range", "10.0.0.0/8", "", false},
		{"half of the address space", "0.0.0.0/1", "", false},
		{"IPv6 range", "", "2402:4e00:1000:810b::/64", false},
		{"no destination", "", "", nil},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got := isDefaultDestination(c.cidr, c.ipv6)
			if c.want == nil {
				assert.Nil(t, got, "no destination is null, not false")
				return
			}
			if assert.NotNil(t, got) {
				assert.Equal(t, c.want, *got)
			}
		})
	}
}

func TestRouteGatewayID(t *testing.T) {
	// Synthetic: a next hop resolves only as the kind its type names. For
	// NORMAL_CVM the ID is a private IP, which must never be looked up as a
	// gateway; no target showed this.
	assert.Equal(t, "nat-example1", routeGatewayID("NAT", "nat-example1", "NAT"))
	assert.Empty(t, routeGatewayID("INTRANAT", "intranat-example1", "NAT"))
	assert.Empty(t, routeGatewayID("NORMAL_CVM", "10.0.0.4", "VPN"))
	assert.Empty(t, routeGatewayID("", "", "PEERCONNECTION"))
}

func TestNatGatewayArgs(t *testing.T) {
	// Synthetic: NatGateway shape from the SDK model vpc/v20170312.NatGateway;
	// no target showed this.
	protected := true
	g := &vpc.NatGateway{
		NatGatewayId: strPtr("nat-example1"), NatGatewayName: strPtr("egress"), State: strPtr("AVAILABLE"),
		NetworkState: strPtr("AVAILABLE"), RestrictState: strPtr("RESTRICTED"), Zone: strPtr("ap-guangzhou-3"),
		InternetMaxBandwidthOut: u64p(100), MaxConcurrentConnection: u64p(1000000),
		DeletionProtectionEnabled: &protected, CreatedTime: strPtr("2023-01-01 00:00:00"),
		PublicIpAddressSet: []*vpc.NatGatewayAddress{
			{AddressId: strPtr("eip-example1"), PublicIpAddress: strPtr("203.0.113.10")},
			nil,
			{PublicIpAddress: strPtr("203.0.113.11")},
		},
		TagSet: []*vpc.Tag{{Key: strPtr("env"), Value: strPtr("prod")}},
	}
	args := natGatewayArgs("ap-guangzhou", g)
	assert.Equal(t, "tencentcloud.vpc.natGateway/ap-guangzhou/nat-example1", args["__id"].Value)
	assert.Equal(t, "egress", args["name"].Value)
	assert.Equal(t, "AVAILABLE", args["state"].Value)
	assert.Equal(t, "ap-guangzhou-3", args["zone"].Value)
	assert.Equal(t, true, args["restricted"].Value)
	assert.Equal(t, []any{"203.0.113.10", "203.0.113.11"}, args["publicIpAddresses"].Value)
	assert.Equal(t, int64(100), args["maxBandwidthOutMbps"].Value)
	assert.Equal(t, int64(1000000), args["maxConcurrentConnections"].Value)
	assert.Equal(t, true, args["deletionProtectionEnabled"].Value)
	assert.Equal(t, map[string]any{"env": "prod"}, args["tags"].Value)

	ids, _ := natGatewayAddresses(g)
	assert.Equal(t, []string{"eip-example1"}, ids, "an address without an ID is not looked up as an elastic IP")

	// Synthetic: a record with only an ID; unreported limits and switches
	// are null, not 0 or off.
	bare := natGatewayArgs("ap-guangzhou", &vpc.NatGateway{NatGatewayId: strPtr("nat-example2")})
	assert.Nil(t, bare["maxBandwidthOutMbps"].Value)
	assert.Nil(t, bare["maxConcurrentConnections"].Value)
	assert.Nil(t, bare["deletionProtectionEnabled"].Value)
	assert.Nil(t, bare["restricted"].Value)
	assert.Equal(t, []any{}, bare["publicIpAddresses"].Value)
}

func TestRestrictedState(t *testing.T) {
	// Synthetic: the two documented values, an absent one and one the SDK
	// does not list; no target showed this.
	if got := restrictedState(strPtr("NORMAL")); assert.NotNil(t, got) {
		assert.False(t, *got)
	}
	if got := restrictedState(strPtr("RESTRICTED")); assert.NotNil(t, got) {
		assert.True(t, *got)
	}
	assert.Nil(t, restrictedState(nil))
	assert.Nil(t, restrictedState(strPtr("SOMETHING_NEW")))
}

func TestPeeringConnectionArgs(t *testing.T) {
	// Synthetic: a connection to a VPC of another account in another region;
	// no target showed this.
	args := peeringConnectionArgs("ap-guangzhou", &vpc.PeerConnection{
		PeeringConnectionId: strPtr("pcx-example1"), PeeringConnectionName: strPtr("shared"), State: strPtr("ACTIVE"),
		SourceVpcId: strPtr("vpc-example1"), PeerVpcId: strPtr("vpc-example2"), Type: strPtr("VPC_PEER"),
		Bandwidth: i64p(100), DestinationRegion: strPtr("ap-singapore"), CreateTime: strPtr("2023-01-01 00:00:00"),
		SourceUin: i64p(100000000001), DestinationUin: i64p(100000000002),
	})
	assert.Equal(t, "tencentcloud.vpc.peeringConnection/ap-guangzhou/pcx-example1", args["__id"].Value)
	assert.Equal(t, "ACTIVE", args["state"].Value)
	assert.Equal(t, "VPC_PEER", args["type"].Value)
	assert.Equal(t, "100000000001", args["ownerUin"].Value)
	assert.Equal(t, "100000000002", args["peerUin"].Value)
	assert.Equal(t, true, args["crossAccount"].Value)
	assert.Equal(t, "ap-singapore", args["peerRegion"].Value)
	assert.Equal(t, "vpc-example2", args["peerVpcId"].Value)

	// Synthetic: a record with only an ID. The peer account is unknown, so
	// whether it is another account is null, not false.
	bare := peeringConnectionArgs("ap-guangzhou", &vpc.PeerConnection{PeeringConnectionId: strPtr("pcx-example2")})
	assert.Nil(t, bare["crossAccount"].Value)
	assert.Nil(t, bare["ownerUin"].Value)
	assert.Nil(t, bare["peerUin"].Value)
	assert.Nil(t, bare["peerVpcId"].Value)
	assert.Nil(t, bare["peerRegion"].Value)
}

func TestPeeringCrossAccount(t *testing.T) {
	// Synthetic: every combination of reported accounts; no target showed
	// this.
	cases := []struct {
		name string
		conn *vpc.PeerConnection
		want any
	}{
		{"same UIN", &vpc.PeerConnection{SourceUin: i64p(100000000001), DestinationUin: i64p(100000000001)}, false},
		{"different UINs", &vpc.PeerConnection{SourceUin: i64p(100000000001), DestinationUin: i64p(100000000002)}, true},
		{"different UINs win over equal app IDs", &vpc.PeerConnection{
			SourceUin: i64p(100000000001), DestinationUin: i64p(100000000002), AppId: i64p(1250000001), PeerAppId: i64p(1250000001),
		}, true},
		{"app IDs when the UINs are missing", &vpc.PeerConnection{AppId: i64p(1250000001), PeerAppId: i64p(1250000002)}, true},
		{"same app ID", &vpc.PeerConnection{AppId: i64p(1250000001), PeerAppId: i64p(1250000001)}, false},
		{"app IDs when one UIN is missing", &vpc.PeerConnection{
			SourceUin: i64p(100000000001), AppId: i64p(1250000001), PeerAppId: i64p(1250000001),
		}, false},
		{"only this side", &vpc.PeerConnection{SourceUin: i64p(100000000001), AppId: i64p(1250000001)}, nil},
		{"a zero peer UIN is not an account", &vpc.PeerConnection{SourceUin: i64p(100000000001), DestinationUin: i64p(0)}, nil},
		{"nothing reported", &vpc.PeerConnection{}, nil},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got := peeringCrossAccount(c.conn)
			if c.want == nil {
				assert.Nil(t, got, "an unknown account is null, not the same account")
				return
			}
			if assert.NotNil(t, got) {
				assert.Equal(t, c.want, *got)
			}
		})
	}
}

func TestPeerVpcID(t *testing.T) {
	// Synthetic: the peer VPC is reported in PeerVpcId, in DestinationVpcId,
	// in both, or not at all; no target showed this.
	assert.Equal(t, "vpc-example2", *peerVpcID(&vpc.PeerConnection{PeerVpcId: strPtr("vpc-example2"), DestinationVpcId: strPtr("vpc-example3")}))
	assert.Equal(t, "vpc-example3", *peerVpcID(&vpc.PeerConnection{PeerVpcId: strPtr(""), DestinationVpcId: strPtr("vpc-example3")}))
	assert.Nil(t, peerVpcID(&vpc.PeerConnection{}))
}

func TestVpnGatewayArgs(t *testing.T) {
	// Synthetic: a prepaid IPsec gateway, VpnGateway shape from the SDK model
	// vpc/v20170312.VpnGateway; no target showed this.
	blocked := false
	args := vpnGatewayArgs("ap-guangzhou", &vpc.VpnGateway{
		VpnGatewayId: strPtr("vpngw-example1"), VpnGatewayName: strPtr("office"), Type: strPtr("IPSEC"),
		State: strPtr("AVAILABLE"), PublicIpAddress: strPtr("203.0.113.20"), IsAddressBlocked: &blocked,
		InternetMaxBandwidthOut: u64p(5), Zone: strPtr("ap-guangzhou-2"),
		CreatedTime: strPtr("2023-01-01 00:00:00"), ExpiredTime: strPtr("2024-01-01 00:00:00"),
	})
	assert.Equal(t, "tencentcloud.vpc.vpnGateway/ap-guangzhou/vpngw-example1", args["__id"].Value)
	assert.Equal(t, "office", args["name"].Value)
	assert.Equal(t, "IPSEC", args["type"].Value)
	assert.Equal(t, "AVAILABLE", args["state"].Value)
	assert.Equal(t, "203.0.113.20", args["publicIpAddress"].Value)
	assert.Equal(t, false, args["publicIpAddressBlocked"].Value)
	assert.Equal(t, int64(5), args["maxBandwidthOutMbps"].Value)
	assert.Equal(t, time.Date(2023, 12, 31, 16, 0, 0, 0, time.UTC), *args["expiresAt"].Value.(*time.Time))

	// Synthetic: a zero expiry and an empty public IP are null, not year 0
	// and an empty address.
	bare := vpnGatewayArgs("ap-guangzhou", &vpc.VpnGateway{
		VpnGatewayId: strPtr("vpngw-example2"), ExpiredTime: strPtr("0000-00-00 00:00:00"), PublicIpAddress: strPtr(""),
	})
	assert.Nil(t, bare["expiresAt"].Value)
	assert.Nil(t, bare["publicIpAddress"].Value)
	assert.Nil(t, bare["publicIpAddressBlocked"].Value)
	assert.Nil(t, bare["maxBandwidthOutMbps"].Value)
}
