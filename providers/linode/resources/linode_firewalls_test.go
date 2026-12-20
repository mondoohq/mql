// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Synthetic: from https://techdocs.akamai.com/linode-api/reference/get-firewalls
const firewallJSON = `{
  "created":"2025-05-01T15:12:51","id":1,"label":"myfw","status":"enabled","tags":[],"updated":"2025-05-01T15:12:51",
  "entities":[
    {"id":5000,"label":"linode5000","parent_entity":null,"type":"linode","url":"/v4/linode/instances/5000"},
    {"id":321,"label":"nb","parent_entity":null,"type":"nodebalancer","url":"/v4/nodebalancers/321"}
  ],
  "rules":{
    "effective_rule_count":3,"fingerprint":"9eb911da","version":1,
    "inbound_policy":"DROP","outbound_policy":"ACCEPT",
    "inbound":[
      {"action":"ACCEPT","addresses":{"ipv4":["0.0.0.0/0"],"ipv6":["::/0"]},"description":"web","label":"accept-inbound-http","ports":"80,443","protocol":"TCP"},
      {"action":"ACCEPT","addresses":{"ipv4":["192.0.2.0/24"]},"description":"ssh","label":"accept-ssh","ports":"22","protocol":"TCP"}
    ],
    "outbound":[
      {"action":"DROP","addresses":{"ipv6":["2001:db8::/32"]},"label":"drop-doc","protocol":"UDP"}
    ]
  }
}`

// Synthetic: firewallJSON, attached to one instance and one NodeBalancer.
func TestFirewalls(t *testing.T) {
	r, _ := testRoot(t, apiRoutes{
		"/networking/firewalls": page(firewallJSON),
		"/linode/instances":     page(`{"id":5000,"label":"linode5000","region":"us-east","type":"g6-nanode-1","status":"running"}`),
		"/nodebalancers":        page(`{"id":321,"label":"nb","region":"us-east"}`),
	})
	list := r.GetFirewalls()
	require.NoError(t, list.Error)
	require.Len(t, list.Data, 1)
	fw := list.Data[0].(*mqlLinodeFirewall)
	assert.Equal(t, "myfw", fw.Label.Data)
	assert.Equal(t, "enabled", fw.Status.Data)
	assert.Equal(t, "DROP", fw.InboundPolicy.Data)
	assert.Equal(t, "ACCEPT", fw.OutboundPolicy.Data)
	assert.Equal(t, int64(1), fw.RulesVersion.Data)

	in := fw.GetInboundRules()
	require.NoError(t, in.Error)
	require.Len(t, in.Data, 2)
	open := in.Data[0].(*mqlLinodeFirewallRule)
	assert.Equal(t, "inbound", open.Direction.Data)
	assert.Equal(t, "ACCEPT", open.Action.Data)
	assert.Equal(t, "80,443", open.Ports.Data)
	assert.Equal(t, []any{"0.0.0.0/0"}, open.Ipv4.Data)
	assert.True(t, open.OpenToAnyAddress.Data)
	ssh := in.Data[1].(*mqlLinodeFirewallRule)
	assert.False(t, ssh.OpenToAnyAddress.Data)
	assert.Empty(t, ssh.Ipv6.Data, "an absent address family is an empty list")

	out := fw.GetOutboundRules()
	require.NoError(t, out.Error)
	require.Len(t, out.Data, 1)
	drop := out.Data[0].(*mqlLinodeFirewallRule)
	assert.Equal(t, "outbound", drop.Direction.Data)
	assert.Equal(t, "UDP", drop.Protocol.Data)
	assert.Empty(t, drop.Ports.Data)
	assert.NotEqual(t, open.MqlID(), drop.MqlID(), "rules in different directions have distinct ids")

	insts := fw.GetLinodes()
	require.NoError(t, insts.Error)
	require.Len(t, insts.Data, 1)
	assert.Equal(t, int64(5000), insts.Data[0].(*mqlLinodeInstance).Id.Data)

	nbs := fw.GetNodeBalancers()
	require.NoError(t, nbs.Error)
	require.Len(t, nbs.Data, 1)
	assert.Equal(t, int64(321), nbs.Data[0].(*mqlLinodeNodeBalancer).Id.Data)
}

func TestAnyAddress(t *testing.T) {
	assert.True(t, anyAddress([]string{"0.0.0.0/0"}))
	assert.True(t, anyAddress([]string{"192.0.2.0/24", "::/0"}))
	// Synthetic: the zero-length prefix written another way.
	assert.True(t, anyAddress([]string{"::0/0"}))
	assert.False(t, anyAddress([]string{"192.0.2.1/32", "2001:db8::/32"}))
	assert.False(t, anyAddress([]string{"not-a-network"}))
	assert.False(t, anyAddress(nil))
}
