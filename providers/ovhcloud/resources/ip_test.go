// Copyright Mondoo, Inc. 2024, 2027
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"errors"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/llx"
)

// ipRoutes answers three blocks: a /30 with two firewalled addresses and one
// address under mitigation, a /32 without any firewall, and an IPv6 block.
// Synthetic: from the ip.json API schema (ipBlock[], ip.IpWithIAM,
// ip.FirewallIp, ip.FirewallNetworkRule, ip.MitigationIp); no target showed
// this. The values of source, the port fields, tcpOption and rule are not
// defined by the schema and are illustrative.
func ipRoutes() map[string]apiRoute {
	b := "/ip/192.0.2.0/30"
	fw := b + "/firewall/192.0.2.1"
	return map[string]apiRoute{
		"/ip": ok(`["192.0.2.0/30","198.51.100.7/32","2001:db8:1::/64"]`),
		b: ok(`{"ip":"192.0.2.0/30","type":"dedicated","description":"web frontends","country":"fr",
			"organisationId":null,"canBeTerminated":false,"routedTo":{"serviceName":"ns1.ip-1-2-3.eu"},
			"iam":{"id":"ip-1","urn":"urn:v1:eu:resource:ip:192.0.2.0/30","tags":{"env":"prod"}}}`),
		"/ip/198.51.100.7/32": ok(`{"ip":"198.51.100.7/32","type":"failover","description":null,"country":null,
			"routedTo":null,"iam":null}`),
		"/ip/2001:db8:1::/64": ok(`{"ip":"2001:db8:1::/64","type":"dedicated","routedTo":{"serviceName":null}}`),

		b + "/firewall":           ok(`["192.0.2.1","192.0.2.2"]`),
		fw:                        ok(`{"ipOnFirewall":"192.0.2.1","enabled":true,"state":"ok"}`),
		b + "/firewall/192.0.2.2": ok(`{"ipOnFirewall":"192.0.2.2","enabled":false,"state":"disableFirewallPending"}`),
		fw + "/rule":              ok(`[0,1,19]`),
		fw + "/rule/0": ok(`{"sequence":0,"action":"permit","protocol":"tcp","source":"any","sourcePort":null,
			"destination":"192.0.2.1/32","destinationPort":"eq 22","fragments":null,"tcpOption":"established",
			"rule":"permit tcp any 192.0.2.1/32 eq 22 established","state":"ok","creationDate":"2024-03-01T10:00:00+01:00"}`),
		fw + "/rule/1": ok(`{"sequence":1,"action":"permit","protocol":"udp","source":"203.0.113.0/24","sourcePort":"eq 53",
			"destination":"192.0.2.1/32","destinationPort":null,"fragments":true,"tcpOption":null,
			"rule":"permit udp 203.0.113.0/24 eq 53 192.0.2.1/32 fragments","state":"creationPending","creationDate":null}`),
		fw + "/rule/19": ok(`{"sequence":19,"action":"deny","protocol":"ipv4","source":"any",
			"destination":"192.0.2.1/32","rule":"deny ipv4 any 192.0.2.1/32","state":"ok","creationDate":"2024-03-01T10:00:00+01:00"}`),
		b + "/firewall/192.0.2.2/rule": ok(`[0]`),
		b + "/firewall/192.0.2.2/rule/0": ok(`{"sequence":0,"action":"deny","protocol":"tcp","source":"any",
			"destination":"192.0.2.2/32","rule":"deny tcp any 192.0.2.2/32","state":"ok"}`),

		b + "/mitigation":           ok(`["192.0.2.1"]`),
		b + "/mitigation/192.0.2.1": ok(`{"ipOnMitigation":"192.0.2.1","auto":false,"permanent":true,"state":"creationPending"}`),

		"/ip/198.51.100.7/32/firewall":   ok(`[]`),
		"/ip/198.51.100.7/32/mitigation": ok(`[]`),
	}
}

func listIPBlocks(t *testing.T, routes map[string]apiRoute) ([]any, *fakeAPI) {
	t.Helper()
	runtime, api := newTestRuntime(t, routes)
	ips := newRoot(t, runtime).GetIps()
	require.NoError(t, ips.Error)
	return ips.Data, api
}

func TestIPBlocks(t *testing.T) {
	blocks, _ := listIPBlocks(t, ipRoutes())
	require.Len(t, blocks, 3)

	b := blocks[0].(*mqlOvhcloudIp)
	assert.Equal(t, "192.0.2.0/30", b.Ip.Data)
	assert.Equal(t, int64(4), b.Version.Data)
	assert.Equal(t, "dedicated", b.Type.Data)
	assert.Equal(t, "web frontends", b.Description.Data)
	assert.Equal(t, "fr", b.Country.Data)
	assert.Equal(t, "ns1.ip-1-2-3.eu", b.RoutedToServiceName.Data)
	assert.Equal(t, "urn:v1:eu:resource:ip:192.0.2.0/30", b.Urn.Data)
	assert.Equal(t, map[string]any{"env": "prod"}, b.Tags.Data)

	// Synthetic: description, country, routedTo and iam are nullable in
	// ip.IpWithIAM; what the API left out is null, not an empty string.
	single := blocks[1].(*mqlOvhcloudIp)
	assert.Equal(t, "failover", single.Type.Data)
	assert.True(t, single.Description.IsNull())
	assert.True(t, single.Country.IsNull())
	assert.True(t, single.RoutedToServiceName.IsNull())
	assert.True(t, single.Urn.IsNull())
	assert.True(t, single.Tags.IsNull())

	// Synthetic: a routedTo block whose serviceName is null.
	v6 := blocks[2].(*mqlOvhcloudIp)
	assert.Equal(t, int64(6), v6.Version.Data)
	assert.True(t, v6.RoutedToServiceName.IsNull())
}

func TestIPFirewallsAndRules(t *testing.T) {
	blocks, _ := listIPBlocks(t, ipRoutes())
	fws := blocks[0].(*mqlOvhcloudIp).GetFirewalls()
	require.NoError(t, fws.Error)
	require.Len(t, fws.Data, 2)

	on := fws.Data[0].(*mqlOvhcloudIpFirewall)
	assert.Equal(t, "192.0.2.1", on.Ip.Data)
	assert.True(t, on.Enabled.Data)
	assert.Equal(t, "ok", on.State.Data)
	off := fws.Data[1].(*mqlOvhcloudIpFirewall)
	assert.False(t, off.Enabled.Data)
	assert.False(t, off.Enabled.IsNull())
	assert.Equal(t, "disableFirewallPending", off.State.Data)

	rules := on.GetRules()
	require.NoError(t, rules.Error)
	require.Len(t, rules.Data, 3)

	ssh := rules.Data[0].(*mqlOvhcloudIpFirewallRule)
	assert.Equal(t, int64(0), ssh.Sequence.Data)
	assert.Equal(t, "permit", ssh.Action.Data)
	assert.Equal(t, "tcp", ssh.Protocol.Data)
	assert.Equal(t, "any", ssh.Source.Data)
	assert.True(t, ssh.SourcePort.IsNull())
	assert.Equal(t, "192.0.2.1/32", ssh.Destination.Data)
	assert.Equal(t, "eq 22", ssh.DestinationPort.Data)
	assert.True(t, ssh.Fragments.IsNull())
	assert.Equal(t, "established", ssh.TcpOption.Data)
	assert.Equal(t, "permit tcp any 192.0.2.1/32 eq 22 established", ssh.Rule.Data)
	assert.Equal(t, "ok", ssh.State.Data)
	require.NotNil(t, ssh.CreatedAt.Data)
	assert.True(t, ssh.CreatedAt.Data.Equal(time.Date(2024, 3, 1, 9, 0, 0, 0, time.UTC)))
	anySrc := ssh.GetPermitsAnySource()
	require.NoError(t, anySrc.Error)
	assert.True(t, anySrc.Data)

	dns := rules.Data[1].(*mqlOvhcloudIpFirewallRule)
	assert.Equal(t, "eq 53", dns.SourcePort.Data)
	assert.True(t, dns.DestinationPort.IsNull())
	assert.True(t, dns.Fragments.Data)
	assert.True(t, dns.TcpOption.IsNull())
	assert.Equal(t, "creationPending", dns.State.Data)
	assert.Nil(t, dns.CreatedAt.Data)
	anySrc = dns.GetPermitsAnySource()
	require.NoError(t, anySrc.Error)
	assert.False(t, anySrc.Data)
	assert.False(t, dns.PermitsAnySource.IsNull())

	// Synthetic: a rule without the nullable properties at all.
	deny := rules.Data[2].(*mqlOvhcloudIpFirewallRule)
	assert.Equal(t, int64(19), deny.Sequence.Data)
	assert.True(t, deny.DestinationPort.IsNull())
	assert.True(t, deny.TcpOption.IsNull())
}

func TestIPFirewallRuleIDsAreUniquePerAddress(t *testing.T) {
	// Synthetic: two addresses of one block each have a rule with sequence 0.
	// With the address missing from the id, the second would read back the
	// first rule (permit) from the cache.
	blocks, _ := listIPBlocks(t, ipRoutes())
	fws := blocks[0].(*mqlOvhcloudIp).GetFirewalls()
	require.NoError(t, fws.Error)
	first := fws.Data[0].(*mqlOvhcloudIpFirewall).GetRules()
	require.NoError(t, first.Error)
	second := fws.Data[1].(*mqlOvhcloudIpFirewall).GetRules()
	require.NoError(t, second.Error)
	require.Len(t, second.Data, 1)
	a := first.Data[0].(*mqlOvhcloudIpFirewallRule)
	b := second.Data[0].(*mqlOvhcloudIpFirewallRule)
	assert.NotEqual(t, a.MqlID(), b.MqlID())
	assert.Equal(t, "permit", a.Action.Data)
	assert.Equal(t, "deny", b.Action.Data)
	assert.Equal(t, "192.0.2.2/32", b.Destination.Data)
}

func TestIPFirewallIDCarriesTheBlock(t *testing.T) {
	// Synthetic: one address listed under a block and under a block that
	// contains it.
	assert.NotEqual(t, ipFirewallID("192.0.2.0/30", "192.0.2.1"), ipFirewallID("192.0.2.0/24", "192.0.2.1"))
	assert.NotEqual(t, ipFirewallID("192.0.2.0/30", "192.0.2.1"), ipFirewallID("192.0.2.0/30", "192.0.2.2"))
}

func TestIPWithoutFirewallAndIPv6(t *testing.T) {
	blocks, api := listIPBlocks(t, ipRoutes())

	// Synthetic: a block none of whose addresses has a firewall answers an
	// empty list.
	single := blocks[1].(*mqlOvhcloudIp)
	fws := single.GetFirewalls()
	require.NoError(t, fws.Error)
	assert.Empty(t, fws.Data)
	mit := single.GetMitigations()
	require.NoError(t, mit.Error)
	assert.Empty(t, mit.Data)
	assert.Equal(t, 1, api.hitCount("/ip/198.51.100.7/32/firewall"))

	// Synthetic: the firewall and mitigation routes list ipv4 values only,
	// so an IPv6 block is not asked. Its routes are absent here and would
	// answer 404.
	v6 := blocks[2].(*mqlOvhcloudIp)
	fws = v6.GetFirewalls()
	require.NoError(t, fws.Error)
	assert.Empty(t, fws.Data)
	mit = v6.GetMitigations()
	require.NoError(t, mit.Error)
	assert.Empty(t, mit.Data)
	assert.Equal(t, 0, api.hitCount("/ip/2001:db8:1::/64/firewall"))
	assert.Equal(t, 0, api.hitCount("/ip/2001:db8:1::/64/mitigation"))
}

func TestIPMitigations(t *testing.T) {
	blocks, _ := listIPBlocks(t, ipRoutes())
	mit := blocks[0].(*mqlOvhcloudIp).GetMitigations()
	require.NoError(t, mit.Error)
	require.Len(t, mit.Data, 1)
	m := mit.Data[0].(*mqlOvhcloudIpMitigation)
	assert.Equal(t, "192.0.2.1", m.Ip.Data)
	assert.False(t, m.Automatic.Data)
	assert.False(t, m.Automatic.IsNull())
	assert.True(t, m.Permanent.Data)
	assert.Equal(t, "creationPending", m.State.Data)
}

func TestIPFirewallRefusedIsAnError(t *testing.T) {
	// Synthetic: a 403 without IAM details on each route; no target showed
	// this. A refused read must not look like "no firewall", "no rules" or
	// "no mitigation".
	forbidden := status(403, `{"class":"Client::Forbidden","message":"This call has not been granted"}`)
	permissions := func(err error) []string {
		var lerr *llx.Error
		require.True(t, errors.As(err, &lerr))
		return lerr.Permissions
	}

	routes := ipRoutes()
	routes["/ip/192.0.2.0/30/firewall"] = forbidden
	routes["/ip/192.0.2.0/30/mitigation"] = forbidden
	blocks, _ := listIPBlocks(t, routes)
	fws := blocks[0].(*mqlOvhcloudIp).GetFirewalls()
	require.ErrorIs(t, fws.Error, llx.ErrForbidden)
	assert.Equal(t, []string{"ip:apiovh:firewall/get"}, permissions(fws.Error))
	mit := blocks[0].(*mqlOvhcloudIp).GetMitigations()
	require.ErrorIs(t, mit.Error, llx.ErrForbidden)
	assert.Equal(t, []string{"ip:apiovh:mitigation/get"}, permissions(mit.Error))

	// One refused rule fails the rule list: a shorter list would hide the
	// permit rule behind it.
	routes = ipRoutes()
	routes["/ip/192.0.2.0/30/firewall/192.0.2.1/rule/1"] = forbidden
	blocks, _ = listIPBlocks(t, routes)
	fws = blocks[0].(*mqlOvhcloudIp).GetFirewalls()
	require.NoError(t, fws.Error)
	rules := fws.Data[0].(*mqlOvhcloudIpFirewall).GetRules()
	require.ErrorIs(t, rules.Error, llx.ErrForbidden)
	assert.Equal(t, []string{"ip:apiovh:firewall/rule/get"}, permissions(rules.Error))

	routes = ipRoutes()
	routes["/ip"] = forbidden
	runtime, _ := newTestRuntime(t, routes)
	ips := newRoot(t, runtime).GetIps()
	require.ErrorIs(t, ips.Error, llx.ErrForbidden)
	assert.Equal(t, []string{"ip:apiovh:get"}, permissions(ips.Error))
}

func TestIPPath(t *testing.T) {
	// Synthetic: the block is one path segment (ipBlock path parameter), so
	// its slash is escaped.
	assert.Equal(t, "/ip/192.0.2.0%2F30", ipPath("192.0.2.0/30"))
	assert.Equal(t, "/ip/2001:db8:1::%2F64", ipPath("2001:db8:1::/64"))
}

func TestIPBlockVersion(t *testing.T) {
	cases := []struct {
		block string
		want  int64
		ok    bool
	}{
		// Synthetic: ipBlock examples in CIDR notation.
		{"192.0.2.0/24", 4, true},
		{"198.51.100.7/32", 4, true},
		{"2001:db8:1::/64", 6, true},
		// Synthetic: a bare address, an IPv4-mapped address and unreadable
		// values; no target showed these.
		{"192.0.2.9", 4, true},
		{"2001:db8::1", 6, true},
		{"::ffff:192.0.2.1/128", 4, true},
		{"", 0, false},
		{"not-an-ip", 0, false},
		{"192.0.2.0/99", 0, false},
	}
	for _, c := range cases {
		got, ok := ipBlockVersion(c.block)
		assert.Equal(t, c.ok, ok, c.block)
		assert.Equal(t, c.want, got, c.block)
	}
}

func TestFirewallRulePermitsAnySource(t *testing.T) {
	cases := []struct {
		name           string
		action, source string
		permits, known bool
	}{
		// Synthetic: the schema types source as a free string; `any` and the
		// CIDR forms are illustrative, no target showed them.
		{"permit any", "permit", "any", true, true},
		{"permit any, other case", "PERMIT", " Any ", true, true},
		{"permit whole IPv4 space", "permit", "0.0.0.0/0", true, true},
		{"permit whole IPv6 space", "permit", "::/0", true, true},
		{"permit a zero-length prefix on another base", "permit", "10.0.0.0/0", true, true},
		{"permit a block", "permit", "203.0.113.0/24", false, true},
		{"permit one address", "permit", "203.0.113.7", false, true},
		{"permit a host block", "permit", "203.0.113.7/32", false, true},
		{"deny any", "deny", "any", false, true},
		{"deny with an unreadable source", "deny", "", false, true},
		// Synthetic: what cannot be read is unknown, never "narrow".
		{"permit with an empty source", "permit", "", false, false},
		{"permit with an unknown word", "permit", "everyone", false, false},
		{"unknown action", "log", "any", false, false},
		{"empty action", "", "203.0.113.0/24", false, false},
	}
	for _, c := range cases {
		permits, known := firewallRulePermitsAnySource(c.action, c.source)
		assert.Equal(t, c.known, known, c.name)
		assert.Equal(t, c.permits, permits, c.name)
	}
}

func TestIPFirewallRulePermitsAnySourceUnknownIsNull(t *testing.T) {
	// Synthetic: a permit rule whose source is not readable; no target
	// showed this. The field is null, so `permitsAnySource == false` does
	// not pass for it.
	routes := ipRoutes()
	routes["/ip/192.0.2.0/30/firewall/192.0.2.2/rule/0"] = ok(`{"sequence":0,"action":"permit","protocol":"tcp","source":"",
		"destination":"192.0.2.2/32","rule":"","state":"ok"}`)
	blocks, _ := listIPBlocks(t, routes)
	fws := blocks[0].(*mqlOvhcloudIp).GetFirewalls()
	require.NoError(t, fws.Error)
	rules := fws.Data[1].(*mqlOvhcloudIpFirewall).GetRules()
	require.NoError(t, rules.Error)
	r := rules.Data[0].(*mqlOvhcloudIpFirewallRule)
	res := r.GetPermitsAnySource()
	require.NoError(t, res.Error)
	assert.True(t, r.PermitsAnySource.IsNull())
}
