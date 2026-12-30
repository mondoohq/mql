// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"errors"
	"testing"

	"github.com/linode/linodego"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
)

// Synthetic: two VPCs shaped after
// https://techdocs.akamai.com/linode-api/reference/get-vpcs. The first has a
// subnet with two instances (one of them not in the instance list), a
// managed database and a NodeBalancer, and an IPv6-only subnet with nothing
// attached. The second has no description and no subnets.
const vpcList = `
{"id":111,"label":"cool-vpc","description":"A description of my VPC.","region":"us-east","created":"2023-07-11T00:00:00","updated":"2023-09-11T00:00:00",
 "ipv6":[{"range":"2001:db8:acad:300::/56"}],
 "subnets":[
  {"id":101,"label":"cool-vpc-subnet","ipv4":"10.0.0.0/24","ipv6":[],"created":"2023-07-11T00:00:00","updated":"2023-09-12T00:00:00",
   "linodes":[
     {"id":123,"interfaces":[{"id":102,"active":true,"config_id":500},{"id":104,"active":false,"config_id":501}]},
     {"id":999,"interfaces":[{"id":900,"active":true,"config_id":null}]}],
   "databases":[{"id":124,"ipv4_range":"10.0.0.16/28","ipv6_ranges":[]}],
   "nodebalancers":[{"id":7,"ipv4_range":"10.0.0.32/30"}]},
  {"id":105,"label":"v6-only","ipv4":null,"ipv6":[{"range":"2001:db8:acad:300::/64"},{"range":""}],"linodes":[],"databases":[],"nodebalancers":[]}
 ]},
{"id":112,"label":"empty-vpc","description":"","region":"eu-central","subnets":[]}`

// Synthetic: the instance and configuration profiles of
// TestInstanceConfigInterfaces: a public interface, a VPC interface in
// subnet 101 of VPC 111 on the booted profile, a VLAN interface, and a
// second VPC interface in the same subnet on a profile that is not booted.
var vpcInstanceRoutes = apiRoutes{
	"/linode/instances": page(`{"id":123,"label":"old","region":"us-east","type":"g6-nanode-1","status":"running","interface_generation":"legacy_config"}`),
	"/linode/instances/123/configs": page(
		`{"id":500,"label":"boot","interfaces":[
			{"id":101,"active":true,"primary":true,"purpose":"public","vpc_id":null,"subnet_id":null,"ipv4":null,"ip_ranges":null},
			{"id":102,"active":true,"primary":false,"purpose":"vpc","vpc_id":111,"subnet_id":101,"ipv4":{"vpc":"10.0.0.2","nat_1_1":"203.0.113.2"},"ip_ranges":[]},
			{"id":103,"active":true,"primary":false,"purpose":"vlan","label":"vlan-1","ipam_address":"10.0.0.1/24","vpc_id":null,"subnet_id":null,"ipv4":null,"ip_ranges":[]}
		]}`,
		`{"id":501,"label":"rescue","interfaces":[
			{"id":104,"active":false,"primary":false,"purpose":"vpc","vpc_id":111,"subnet_id":101,"ipv4":{"vpc":"10.0.0.3","nat_1_1":null},"ip_ranges":[]}
		]}`,
	),
}

func withRoutes(base apiRoutes, extra apiRoutes) apiRoutes {
	out := apiRoutes{}
	for k, v := range base {
		out[k] = v
	}
	for k, v := range extra {
		out[k] = v
	}
	return out
}

func resourceIDs(t *testing.T, list []any) []int64 {
	t.Helper()
	out := []int64{}
	for _, x := range list {
		switch v := x.(type) {
		case *mqlLinodeInstance:
			out = append(out, v.Id.Data)
		case *mqlLinodeInstanceInterface:
			out = append(out, v.Id.Data)
		case *mqlLinodeDatabase:
			out = append(out, v.Id.Data)
		case *mqlLinodeNodeBalancer:
			out = append(out, v.Id.Data)
		case *mqlLinodeVpcSubnet:
			out = append(out, v.Id.Data)
		default:
			t.Fatalf("unexpected resource %T", x)
		}
	}
	return out
}

// Synthetic: vpcList with the instance of vpcInstanceRoutes, a database in
// subnet 101, one in no VPC, and a NodeBalancer.
func TestVpcs(t *testing.T) {
	r, calls := testRoot(t, withRoutes(vpcInstanceRoutes, apiRoutes{
		"/vpcs": page(vpcList),
		"/databases/instances": page(
			`{"id":124,"label":"in-vpc","engine":"postgresql","hosts":{"primary":"lin-124.servers.linodedb.net"},"port":5432,"private_network":{"vpc_id":111,"subnet_id":101,"public_access":false},"region":"us-east","status":"active","type":"g6-nanode-1","version":"16.4"}`,
			databaseClosed,
		),
		"/nodebalancers": page(`{"id":7,"label":"nb","region":"us-east"}`, `{"id":8,"label":"other","region":"us-east"}`),
	}))
	vpcs := r.GetVpcs()
	require.NoError(t, vpcs.Error)
	require.Len(t, vpcs.Data, 2)

	vpc := vpcs.Data[0].(*mqlLinodeVpc)
	assert.Equal(t, int64(111), vpc.Id.Data)
	assert.Equal(t, "cool-vpc", vpc.Label.Data)
	assert.Equal(t, "A description of my VPC.", vpc.Description.Data)
	assert.Equal(t, "us-east", vpc.Region.Data)
	assert.Equal(t, []any{"2001:db8:acad:300::/56"}, vpc.Ipv6Ranges.Data)
	assert.Equal(t, "2023-07-11", vpc.CreatedAt.Data.Format("2006-01-02"))
	assert.Equal(t, "2023-09-11", vpc.UpdatedAt.Data.Format("2006-01-02"))

	subnets := vpc.GetSubnets()
	require.NoError(t, subnets.Error)
	require.Equal(t, []int64{101, 105}, resourceIDs(t, subnets.Data))

	sn := subnets.Data[0].(*mqlLinodeVpcSubnet)
	assert.Equal(t, "cool-vpc-subnet", sn.Label.Data)
	assert.Equal(t, "10.0.0.0/24", sn.Ipv4Range.Data)
	assert.Empty(t, sn.Ipv6Ranges.Data)
	assert.Equal(t, "2023-07-11", sn.CreatedAt.Data.Format("2006-01-02"))
	assert.Equal(t, "2023-09-12", sn.UpdatedAt.Data.Format("2006-01-02"))

	t.Run("a subnet resolves what is attached to it", func(t *testing.T) {
		parent := sn.GetVpc()
		require.NoError(t, parent.Error)
		assert.Same(t, vpc, parent.Data)

		insts := sn.GetInstances()
		require.NoError(t, insts.Error)
		assert.Equal(t, []int64{123}, resourceIDs(t, insts.Data), "instance 999 is not in the instance list")

		ifaces := sn.GetInterfaces()
		require.NoError(t, ifaces.Error)
		assert.Equal(t, []int64{102, 104}, resourceIDs(t, ifaces.Data), "the public and VLAN interfaces are in no subnet")
		assert.Equal(t, []any{"203.0.113.2"}, ifaces.Data[0].(*mqlLinodeInstanceInterface).Nat1To1Addresses.Data)

		dbs := sn.GetDatabases()
		require.NoError(t, dbs.Error)
		assert.Equal(t, []int64{124}, resourceIDs(t, dbs.Data))

		nbs := sn.GetNodeBalancers()
		require.NoError(t, nbs.Error)
		assert.Equal(t, []int64{7}, resourceIDs(t, nbs.Data))
	})

	t.Run("an IPv6-only subnet with nothing attached", func(t *testing.T) {
		v6 := subnets.Data[1].(*mqlLinodeVpcSubnet)
		assert.True(t, v6.Ipv4Range.IsNull(), "a null IPv4 range stays null")
		assert.Equal(t, []any{"2001:db8:acad:300::/64"}, v6.Ipv6Ranges.Data, "an empty range is left out")
		assert.True(t, v6.CreatedAt.IsNull(), "an absent timestamp is null, not year 1")
		for name, list := range map[string]*plugin.TValue[[]any]{
			"instances":     v6.GetInstances(),
			"interfaces":    v6.GetInterfaces(),
			"databases":     v6.GetDatabases(),
			"nodeBalancers": v6.GetNodeBalancers(),
		} {
			require.NoError(t, list.Error, name)
			assert.Empty(t, list.Data, name)
		}
		assert.NotEqual(t, sn.MqlID(), v6.MqlID())
	})

	t.Run("a VPC without description or subnets", func(t *testing.T) {
		empty := vpcs.Data[1].(*mqlLinodeVpc)
		assert.True(t, empty.Description.IsNull(), "an empty description is null")
		assert.Empty(t, empty.Ipv6Ranges.Data)
		assert.True(t, empty.CreatedAt.IsNull())
		sub := empty.GetSubnets()
		require.NoError(t, sub.Error)
		assert.Empty(t, sub.Data)
	})

	t.Run("an interface resolves its VPC and subnet", func(t *testing.T) {
		ifaces := r.GetInstances().Data[0].(*mqlLinodeInstance).GetInterfaces()
		require.NoError(t, ifaces.Error)
		require.Len(t, ifaces.Data, 4)

		pub := ifaces.Data[0].(*mqlLinodeInstanceInterface)
		assert.True(t, pub.GetVpc().IsNull(), "a public interface is in no VPC")
		assert.True(t, pub.GetSubnet().IsNull())

		in := ifaces.Data[1].(*mqlLinodeInstanceInterface)
		v := in.GetVpc()
		require.NoError(t, v.Error)
		assert.Same(t, vpc, v.Data)
		s := in.GetSubnet()
		require.NoError(t, s.Error)
		assert.Same(t, sn, s.Data)
	})

	t.Run("a database resolves its VPC and subnet", func(t *testing.T) {
		dbs := r.GetDatabases()
		require.NoError(t, dbs.Error)
		inVpc := dbs.Data[0].(*mqlLinodeDatabase)
		v := inVpc.GetVpc()
		require.NoError(t, v.Error)
		assert.Same(t, vpc, v.Data)
		s := inVpc.GetSubnet()
		require.NoError(t, s.Error)
		assert.Same(t, sn, s.Data)

		closed := dbs.Data[1].(*mqlLinodeDatabase)
		assert.True(t, closed.GetVpc().IsNull(), "a cluster in no VPC")
		assert.True(t, closed.GetSubnet().IsNull())
	})

	assert.Equal(t, 1, calls.get("/vpcs"), "every reference resolves through one VPC list")
	assert.Equal(t, 1, calls.get("/linode/instances/123/configs"), "the subnet shares the interface list of the instance")
}

// Synthetic: an interface without a VPC on an account whose VPC list is not
// routed, so any call to it fails the test.
func TestInterfaceWithoutVpcMakesNoCall(t *testing.T) {
	r, _ := testRoot(t, vpcInstanceRoutes)
	ifaces := r.GetInstances().Data[0].(*mqlLinodeInstance).GetInterfaces()
	require.NoError(t, ifaces.Error)
	pub := ifaces.Data[0].(*mqlLinodeInstanceInterface)
	v := pub.GetVpc()
	require.NoError(t, v.Error)
	assert.True(t, v.IsNull())
	s := pub.GetSubnet()
	require.NoError(t, s.Error)
	assert.True(t, s.IsNull())
}

// Synthetic: a VPC interface whose VPC the list does not hold, as for a
// restricted user without a grant on it; no target showed this.
func TestInterfaceVpcNotListed(t *testing.T) {
	r, _ := testRoot(t, withRoutes(vpcInstanceRoutes, apiRoutes{"/vpcs": page()}))
	ifaces := r.GetInstances().Data[0].(*mqlLinodeInstance).GetInterfaces()
	require.NoError(t, ifaces.Error)
	in := ifaces.Data[1].(*mqlLinodeInstanceInterface)
	v := in.GetVpc()
	require.NoError(t, v.Error)
	assert.True(t, v.IsNull())
	s := in.GetSubnet()
	require.NoError(t, s.Error)
	assert.True(t, s.IsNull())
}

// Synthetic: a token without vpc:read_only. The list and every reference
// into it report the refusal instead of a null.
func TestVpcsRefused(t *testing.T) {
	r, _ := testRoot(t, withRoutes(vpcInstanceRoutes, apiRoutes{
		"/vpcs": `!403 {"errors":[{"reason":"Unauthorized"}]}`,
	}))
	vpcs := r.GetVpcs()
	require.Error(t, vpcs.Error)
	assert.Equal(t, llx.ErrorKind_ERROR_KIND_FORBIDDEN, llx.KindOf(vpcs.Error))
	var lerr *llx.Error
	require.True(t, errors.As(vpcs.Error, &lerr))
	assert.Equal(t, []string{"vpc:read_only"}, lerr.Permissions)

	ifaces := r.GetInstances().Data[0].(*mqlLinodeInstance).GetInterfaces()
	require.NoError(t, ifaces.Error)
	in := ifaces.Data[1].(*mqlLinodeInstanceInterface)
	assert.True(t, errors.Is(in.GetVpc().Error, llx.ErrForbidden))
	assert.True(t, errors.Is(in.GetSubnet().Error, llx.ErrForbidden))
	assert.Nil(t, r.vpcsByID, "a failed list leaves the index unset")
	assert.Nil(t, r.subnetsByID)
}

// Synthetic: a subnet as the API documents it, and one with no attachment
// lists at all.
func TestSubnetAttachmentIDs(t *testing.T) {
	insts, dbs, nbs := subnetAttachmentIDs(&linodego.VPCSubnet{
		Linodes:       []linodego.VPCSubnetLinode{{ID: 3}, {ID: 1}},
		Databases:     []linodego.VPCSubnetDatabase{{ID: 20}},
		Nodebalancers: []linodego.VPCSubnetNodebalancers{{ID: 30}, {ID: 31}},
	})
	assert.Equal(t, []int{3, 1}, insts, "the order of the API is kept")
	assert.Equal(t, []int{20}, dbs)
	assert.Equal(t, []int{30, 31}, nbs)

	insts, dbs, nbs = subnetAttachmentIDs(&linodego.VPCSubnet{})
	assert.Empty(t, insts)
	assert.Empty(t, dbs)
	assert.Empty(t, nbs)
}
