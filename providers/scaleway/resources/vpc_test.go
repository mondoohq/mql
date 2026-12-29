// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"encoding/json"
	"testing"

	vpc "github.com/scaleway/scaleway-sdk-go/api/vpc/v2"
	vpcgw "github.com/scaleway/scaleway-sdk-go/api/vpcgw/v2"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestPrivateNetworkArgs(t *testing.T) {
	// Synthetic: from https://www.scaleway.com/en/developers/api/vpc/ (List Private Networks)
	var resp vpc.ListPrivateNetworksResponse
	require.NoError(t, json.Unmarshal([]byte(`{"private_networks":[{
		"id": "pn-1",
		"name": "backend",
		"organization_id": "org",
		"project_id": "proj",
		"region": "fr-par",
		"tags": ["prod"],
		"created_at": "2024-03-01T10:00:00Z",
		"updated_at": "2024-03-01T10:00:00Z",
		"subnets": [
			{"id": "s6", "subnet": "fd5f:519c:6d46:2728::/64", "private_network_id": "pn-1", "vpc_id": "vpc-1"},
			{"id": "s4", "subnet": "172.16.4.0/22", "private_network_id": "pn-1", "vpc_id": "vpc-1"}
		],
		"vpc_id": "vpc-1",
		"dhcp_enabled": true,
		"default_route_propagation_enabled": false
	}],"total_count":1}`), &resp))
	require.Len(t, resp.PrivateNetworks, 1)

	args := privateNetworkArgs(resp.PrivateNetworks[0])
	assert.Equal(t, "scaleway.vpc.privateNetwork/fr-par/pn-1", args["__id"].Value)
	assert.Equal(t, "172.16.4.0/22", args["ipv4Subnet"].Value, "the IPv4 subnet is found regardless of order")
	assert.Equal(t, []any{"fd5f:519c:6d46:2728::/64"}, args["ipv6Subnets"].Value)
	assert.Equal(t, true, args["dhcpEnabled"].Value)
	assert.Equal(t, false, args["defaultRoutePropagationEnabled"].Value)
}

func TestVPCACLDicts(t *testing.T) {
	// Synthetic: built from the field names of the SDK's GetACLResponse (vpc/v2, Get ACL rules of a VPC);
	// no target showed this.
	var resp vpc.GetACLResponse
	require.NoError(t, json.Unmarshal([]byte(`{"rules":[
		{"protocol":"TCP","source":"172.16.4.0/22","src_port_low":0,"src_port_high":65535,
		 "destination":"172.16.8.0/22","dst_port_low":5432,"dst_port_high":5433,"action":"accept","description":"app to db"},
		{"protocol":"ANY","source":"0.0.0.0/0","src_port_low":0,"src_port_high":0,
		 "destination":"0.0.0.0/0","dst_port_low":0,"dst_port_high":0,"action":"drop","description":null}
	],"default_policy":"drop"}`), &resp))
	assert.Equal(t, "drop", enumString(resp.DefaultPolicy))

	dicts := vpcACLDicts(resp.Rules)
	require.Len(t, dicts, 2)
	assert.Equal(t, map[string]any{
		"protocol": "TCP", "action": "accept", "description": "app to db",
		"source": "172.16.4.0/22", "sourcePortLow": int64(0), "sourcePortHigh": int64(65535),
		"destination": "172.16.8.0/22", "destinationPortLow": int64(5432), "destinationPortHigh": int64(5433),
	}, dicts[0])
	second := dicts[1].(map[string]any)
	assert.Equal(t, "ANY", second["protocol"], "the rules keep the API's order")
	assert.Equal(t, "drop", second["action"])
	assert.Equal(t, "", second["description"], "an absent description is empty")

	// Synthetic: an IPv6 rule whose action the API does not name, between nil entries; no target showed this.
	var v6 vpc.GetACLResponse
	require.NoError(t, json.Unmarshal([]byte(`{"rules":[null,
		{"protocol":"UDP","source":"fd5f:519c:6d46:2728::/64","destination":"::/0","action":"unknown_action"}
	],"default_policy":"unknown_action"}`), &v6))
	assert.Equal(t, "", enumString(v6.DefaultPolicy), "an unreported policy is empty, never accept or drop")
	dicts = vpcACLDicts(v6.Rules)
	require.Len(t, dicts, 1)
	assert.Equal(t, "fd5f:519c:6d46:2728::/64", dicts[0].(map[string]any)["source"])
	assert.Equal(t, "::/0", dicts[0].(map[string]any)["destination"])
	assert.Equal(t, "", dicts[0].(map[string]any)["action"])

	// Synthetic: a VPC without rules; no target showed this.
	assert.Empty(t, vpcACLDicts(nil))
}

func TestSplitSubnetsWithoutIPv4(t *testing.T) {
	// Synthetic: an IPv6-only network; no target showed this.
	ipv4, ipv6 := splitSubnets([]*vpc.Subnet{nil, {}})
	assert.Equal(t, "", ipv4)
	assert.Empty(t, ipv6)
}

// Synthetic: from https://www.scaleway.com/en/developers/api/public-gateway/ (List Public Gateways)
const gatewayJSON = `{"gateways":[{
	"id": "gw-1",
	"organization_id": "org",
	"project_id": "proj",
	"created_at": "2024-05-01T08:00:00Z",
	"updated_at": "2024-05-01T08:00:00Z",
	"type": "VPC-GW-S",
	"bandwidth": 100000000,
	"status": "running",
	"name": "egress",
	"tags": [],
	"ipv4": {"id": "ip-1", "address": "51.158.0.20", "zone": "fr-par-1"},
	"gateway_networks": [{
		"id": "gn-1", "gateway_id": "gw-1", "private_network_id": "pn-1",
		"mac_address": "02:00:00:00:00:01", "masquerade_enabled": true,
		"status": "ready", "push_default_route": true, "zone": "fr-par-1"
	}],
	"version": "0.7.4",
	"can_upgrade_to": null,
	"bastion_enabled": true,
	"bastion_port": 61000,
	"smtp_enabled": false,
	"is_legacy": false,
	"bastion_allowed_ips": ["203.0.113.0/24", "0.0.0.0/0"],
	"zone": "fr-par-1"
}],"total_count":1}`

func TestGatewayArgs(t *testing.T) {
	var resp vpcgw.ListGatewaysResponse
	require.NoError(t, json.Unmarshal([]byte(gatewayJSON), &resp))
	require.Len(t, resp.Gateways, 1)
	g := resp.Gateways[0]

	args := gatewayArgs(g)
	assert.Equal(t, "scaleway.vpc.publicGateway/fr-par-1/gw-1", args["__id"].Value)
	assert.Equal(t, "51.158.0.20", args["ipAddress"].Value)
	assert.Equal(t, int64(61000), args["bastionPort"].Value)
	assert.Equal(t, []any{"203.0.113.0/24", "0.0.0.0/0"}, args["allowedIpRanges"].Value)
	assert.Equal(t, true, args["bastionOpenToInternet"].Value)
	assert.Equal(t, false, args["smtpEnabled"].Value)
	assert.Equal(t, "", args["canUpgradeTo"].Value, "an up-to-date gateway has nothing to upgrade to")

	gn := gatewayNetworkArgs(g.GatewayNetworks[0])
	assert.Equal(t, true, gn["masqueradeEnabled"].Value)
	assert.Equal(t, true, gn["pushDefaultRoute"].Value)
	assert.Equal(t, "ready", gn["status"].Value)
}

func TestBastionOpenToInternet(t *testing.T) {
	// Synthetic: bastion settings; no target showed this.
	var resp vpcgw.ListGatewaysResponse
	require.NoError(t, json.Unmarshal([]byte(gatewayJSON), &resp))
	g := resp.Gateways[0]

	g.BastionEnabled = false
	assert.Equal(t, false, gatewayArgs(g)["bastionOpenToInternet"].Value, "a disabled bastion is not reachable")

	g.BastionEnabled = true
	g.BastionAllowedIPs = g.BastionAllowedIPs[:1]
	assert.Equal(t, false, gatewayArgs(g)["bastionOpenToInternet"].Value, "an office range only")

	g.IPv4 = nil
	assert.Equal(t, "", gatewayArgs(g)["ipAddress"].Value)
}

func TestPatRuleArgs(t *testing.T) {
	// Synthetic: from https://www.scaleway.com/en/developers/api/public-gateway/ (List PAT rules)
	var resp vpcgw.ListPatRulesResponse
	require.NoError(t, json.Unmarshal([]byte(`{"pat_rules":[{
		"id": "pat-1", "gateway_id": "gw-1", "public_port": 2222,
		"private_ip": "172.16.4.7", "private_port": 22, "protocol": "tcp", "zone": "fr-par-1"
	},{
		"id": "pat-2", "gateway_id": "gw-2", "public_port": 8080,
		"private_ip": "172.16.4.8", "private_port": 80, "protocol": "tcp", "zone": "fr-par-1"
	},{
		"id": "pat-3", "gateway_id": "gw-1", "public_port": 2223,
		"private_ip": "172.16.4.9", "private_port": 22, "protocol": "tcp", "zone": "fr-par-1"
	}],"total_count":3}`), &resp))
	// One zone listing serves every gateway of the zone.
	byGateway := groupBy(resp.PatRules, func(p *vpcgw.PatRule) string { return p.GatewayID })
	require.Len(t, byGateway["gw-1"], 2)
	assert.Equal(t, "pat-3", byGateway["gw-1"][1].ID)
	require.Len(t, byGateway["gw-2"], 1)
	assert.Empty(t, byGateway["gw-3"])
	args := patRuleArgs(resp.PatRules[0])
	assert.Equal(t, int64(2222), args["publicPort"].Value)
	assert.Equal(t, "172.16.4.7", args["privateIp"].Value)
	assert.Equal(t, int64(22), args["privatePort"].Value)
	assert.Equal(t, "tcp", args["protocol"].Value)
}
