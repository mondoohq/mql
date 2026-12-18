// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"errors"
	"testing"

	"github.com/stretchr/testify/assert"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
)

func TestSecurityGroupRuleIncludesPublicSource(t *testing.T) {
	// Synthetic: remote IP prefixes built for the coverage rule.
	tests := []struct {
		prefix string
		want   bool
	}{
		{"0.0.0.0/0", true},
		{"::/0", true},
		{"0.0.0.0/1", true},
		{"2.0.0.0/7", true},
		// Synthetic: a lone public /8 or IPv6 /32 counted under the old /8
		// rule; netx does not count it.
		{"13.0.0.0/8", false},
		{"2600:1f00::/32", false},
		{"10.0.0.0/8", false},
		{"203.0.113.5/32", false},
	}
	for _, tt := range tests {
		t.Run(tt.prefix, func(t *testing.T) {
			r := &mqlOpenstackSecurityGroupRule{}
			r.RemoteIpPrefix = plugin.TValue[string]{Data: tt.prefix, State: plugin.StateIsSet}
			got, err := r.includesPublicSource()
			assert.NoError(t, err)
			assert.Equal(t, tt.want, got)
		})
	}
}

func TestSecurityGroupPortRule(t *testing.T) {
	// Synthetic: Neutron rule shapes from the security group rule API reference.
	src := []string{"0.0.0.0/0"}
	assert.Equal(t, portRule{anyProtocol: true, allPorts: true, protocol: "", sources: src}, securityGroupPortRule("", 0, 0, src))
	assert.Equal(t, portRule{protocol: "tcp", from: 22, to: 22, sources: src}, securityGroupPortRule("TCP", 22, 22, src))
	assert.Equal(t, portRule{protocol: "tcp", from: 22, to: 22, sources: src}, securityGroupPortRule("6", 22, 0, src))
	assert.Equal(t, portRule{protocol: "udp", allPorts: true, sources: src}, securityGroupPortRule("udp", 0, 0, src))
	// ICMP type 8 code 0 is stored in the port range, but it is not a port.
	assert.Equal(t, portRule{protocol: "icmp", allPorts: true, sources: src}, securityGroupPortRule("icmp", 8, 0, src))
}

func TestPortBypassesSecurityGroups(t *testing.T) {
	// Synthetic: each case is a state the port's portSecurityEnabled field can
	// be in, not a value read from a cloud.
	tests := []struct {
		name  string
		value *plugin.TValue[bool]
		want  bool
	}{
		{"port security disabled", &plugin.TValue[bool]{Data: false, State: plugin.StateIsSet}, true},
		{"port security enabled", &plugin.TValue[bool]{Data: true, State: plugin.StateIsSet}, false},
		{"not reported (no port-security extension)", &plugin.TValue[bool]{State: plugin.StateIsSet | plugin.StateIsNull}, false},
		{"not resolved", &plugin.TValue[bool]{}, false},
		{"read failed", &plugin.TValue[bool]{State: plugin.StateIsSet, Error: errors.New("forbidden")}, false},
		{"nil", nil, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.Equal(t, tt.want, portBypassesSecurityGroups(tt.value))
		})
	}
}

func TestSecurityGroupInternetReachable(t *testing.T) {
	// Synthetic: a group's evaluated fields preset, so the derived predicate
	// reads them without a cloud.
	set := plugin.StateIsSet
	portOn := func(external bool) *mqlOpenstackPort {
		net := &mqlOpenstackNetwork{}
		net.External = plugin.TValue[bool]{Data: external, State: set}
		port := &mqlOpenstackPort{}
		port.Id = plugin.TValue[string]{Data: "port-1", State: set}
		port.Network = plugin.TValue[*mqlOpenstackNetwork]{Data: net, State: set}
		return port
	}
	group := func(open bool, ports ...any) *mqlOpenstackSecurityGroup {
		sg := &mqlOpenstackSecurityGroup{}
		sg.AllowsPublicIngress = plugin.TValue[bool]{Data: open, State: set}
		sg.Ports = plugin.TValue[[]any]{Data: ports, State: set}
		return sg
	}

	got, err := group(true, portOn(true)).internetReachable()
	assert.NoError(t, err)
	assert.True(t, got, "open rules on a port on an external network")

	got, err = group(false, portOn(true)).internetReachable()
	assert.NoError(t, err)
	assert.False(t, got, "a public port, but the rules open nothing to the internet")

	got, err = group(true).internetReachable()
	assert.NoError(t, err)
	assert.False(t, got, "open rules on a group attached to no port")
}
