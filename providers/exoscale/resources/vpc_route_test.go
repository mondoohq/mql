// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"encoding/json"
	"net"
	"testing"

	v3 "github.com/exoscale/egoscale/v3"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Synthetic: ListRoutes entries in the target formats the Exoscale routing
// documentation shows (ip= for a next hop, cidr= for the route of a subnet);
// no live VPC was read.
func TestRouteArgs(t *testing.T) {
	var res v3.ListRoutesResponse
	require.NoError(t, json.Unmarshal([]byte(`{"routes": [
		{"id": "r1", "kind": "Subnet", "destination": "0.0.0.0/0", "description": "egress", "target": "ip=10.26.0.10"},
		{"id": "r2", "kind": "Vpc", "destination": "10.42.0.0/16", "description": "Default route for subnet", "target": "cidr=10.42.0.0/16"}
	]}`), &res))
	require.Len(t, res.Routes, 2)

	a := routeArgs(res.Routes[0])
	assert.Equal(t, "exoscale.vpc.route/r1", a["__id"].Value)
	assert.Equal(t, "r1", a["id"].Value)
	assert.Equal(t, "Subnet", a["kind"].Value)
	assert.Equal(t, "0.0.0.0/0", a["destination"].Value)
	assert.Equal(t, "egress", a["description"].Value)
	assert.Equal(t, "ip=10.26.0.10", a["target"].Value)
	assert.Equal(t, "ip", a["targetType"].Value)
	assert.Equal(t, true, a["isDefaultRoute"].Value)

	b := routeArgs(res.Routes[1])
	assert.Equal(t, "Vpc", b["kind"].Value)
	assert.Equal(t, "cidr", b["targetType"].Value)
	assert.Equal(t, false, b["isDefaultRoute"].Value)
}

// Synthetic: a route with none of the optional fields.
func TestRouteArgsAbsentValues(t *testing.T) {
	a := routeArgs(v3.ListRouteEntry{ID: "r1"})
	assert.Nil(t, a["targetType"].Value)
	assert.Nil(t, a["isDefaultRoute"].Value)
	assert.Equal(t, "", a["target"].Value)
}

// Synthetic: target spellings, including ones no target showed.
func TestSplitRouteTarget(t *testing.T) {
	cases := []struct{ in, typ, value string }{
		{"ip=10.26.0.10", "ip", "10.26.0.10"},
		{"cidr=10.42.0.0/16", "cidr", "10.42.0.0/16"},
		{"IP=10.0.0.1", "ip", "10.0.0.1"},
		{"10.0.0.1", "", ""},
		{"=10.0.0.1", "", ""},
		{"", "", ""},
	}
	for _, c := range cases {
		typ, value := splitRouteTarget(c.in)
		assert.Equal(t, c.typ, typ, c.in)
		assert.Equal(t, c.value, value, c.in)
	}
}

// Synthetic: default and specific destinations in both families.
func TestIsDefaultDestination(t *testing.T) {
	assert.Equal(t, true, isDefaultDestination("0.0.0.0/0").Value)
	assert.Equal(t, true, isDefaultDestination("::/0").Value)
	assert.Equal(t, false, isDefaultDestination("10.0.0.0/8").Value)
	assert.Equal(t, false, isDefaultDestination("0.0.0.0/1").Value)
	assert.Nil(t, isDefaultDestination("").Value)
	assert.Nil(t, isDefaultDestination("not-a-cidr").Value)
}

// Synthetic: blocks equal by value but not by spelling, and unequal ones.
func TestSameBlock(t *testing.T) {
	assert.True(t, sameBlock("10.42.0.0/16", "10.42.0.0/16"))
	assert.True(t, sameBlock("10.42.1.0/16", "10.42.0.0/16"))
	assert.False(t, sameBlock("10.42.0.0/16", "10.42.0.0/24"))
	assert.False(t, sameBlock("10.42.0.0/16", "10.43.0.0/16"))
	assert.False(t, sameBlock("", "10.42.0.0/16"))
}

// Synthetic: GetSubnet instance lists of two subnets of one VPC, decoded as
// the API encodes them.
func TestInstanceIDByAddress(t *testing.T) {
	var a, b v3.Subnet
	require.NoError(t, json.Unmarshal([]byte(`{"id": "s1", "instances": [
		{"id": "i1", "name": "web", "ipv4": "10.26.0.5"}
	]}`), &a))
	require.NoError(t, json.Unmarshal([]byte(`{"id": "s2", "instances": [
		{"id": "i2", "name": "nat", "ipv4": "10.27.0.10"},
		{"id": "i3", "name": "v6", "ipv6": "fd00::10"}
	]}`), &b))
	attached := [][]v3.SubnetInstances{a.Instances, b.Instances}

	assert.Equal(t, "i2", instanceIDByAddress(attached, "10.27.0.10"))
	assert.Equal(t, "i1", instanceIDByAddress(attached, "10.26.0.5"))
	assert.Equal(t, "i3", instanceIDByAddress(attached, "fd00::10"))
	assert.Equal(t, "", instanceIDByAddress(attached, "10.27.0.11"))
	assert.Equal(t, "", instanceIDByAddress(attached, ""))
	assert.Equal(t, "", instanceIDByAddress(nil, "10.27.0.10"))
}

// Synthetic: a 16-byte IPv4 address from the SDK matches its dotted form.
func TestSameIP(t *testing.T) {
	assert.True(t, sameIP(net.ParseIP("10.0.0.1").To16(), "10.0.0.1"))
	assert.False(t, sameIP(nil, "10.0.0.1"))
	assert.False(t, sameIP(net.ParseIP("10.0.0.1"), "garbage"))
}
