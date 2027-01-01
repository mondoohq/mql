// Copyright Mondoo, Inc. 2024, 2027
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

func TestAPIAddressHost(t *testing.T) {
	// Synthetic: api_address spellings built for the parser; no target showed
	// this.
	for in, want := range map[string]string{
		"https://203.0.113.10:6443":   "203.0.113.10",
		"https://[2001:db8::10]:6443": "2001:db8::10",
		"https://api.example.test":    "api.example.test",
		"10.0.0.5:6443":               "10.0.0.5",
		" https://10.0.0.5:6443 ":     "10.0.0.5",
		"":                            "",
		"https://%zz":                 "",
	} {
		assert.Equal(t, want, apiAddressHost(in), in)
	}
}

func TestClusterAPIFloatingIPAssigned(t *testing.T) {
	// Synthetic: combinations of the cluster's floating IP settings; no target
	// showed this.
	yes, no := true, false
	tests := []struct {
		name              string
		masterLb          bool
		floatingIPEnabled bool
		label             *bool
		want              bool
	}{
		{"load balancer, label on overrides nodes off", true, false, &yes, true},
		{"load balancer, label off overrides nodes on", true, true, &no, false},
		{"load balancer, no label falls back to nodes on", true, true, nil, true},
		{"load balancer, no label falls back to nodes off", true, false, nil, false},
		{"no load balancer ignores the label", false, false, &yes, false},
		{"no load balancer follows the nodes", false, true, &no, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.Equal(t, tt.want, clusterAPIFloatingIPAssigned(tt.masterLb, tt.floatingIPEnabled, tt.label))
		})
	}
}

func TestClusterAPIPubliclyAccessible(t *testing.T) {
	// Synthetic: API addresses built for each outcome; no target showed this.
	yes, no := true, false
	tests := []struct {
		name          string
		hasFloatingIP bool
		apiAddress    string
		want          *bool
	}{
		{"floating IP on a private range", true, "https://172.24.4.10:6443", &yes},
		{"floating IP, no address yet", true, "", &yes},
		{"public address without a floating IP", false, "https://8.8.8.8:6443", &yes},
		{"public IPv6 address", false, "https://[2600:1f00::10]:6443", &yes},
		{"private address without a floating IP", false, "https://10.0.0.5:6443", &no},
		{"shared address space is not public", false, "https://100.64.0.5:6443", &no},
		{"unique local IPv6 address", false, "https://[fd00::5]:6443", &no},
		{"loopback address", false, "https://127.0.0.1:6443", &no},
		// Unknown must stay null: a false here would read as "closed".
		{"no address yet", false, "", nil},
		{"host name", false, "https://api.example.test:6443", nil},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.Equal(t, tt.want, clusterAPIPubliclyAccessible(tt.hasFloatingIP, tt.apiAddress))
		})
	}
}

func TestClusterAPIOpenToWorld(t *testing.T) {
	// Synthetic: allowed-CIDR lists built for each outcome; no target showed
	// this.
	yes, no := true, false
	tests := []struct {
		name     string
		masterLb bool
		cidrs    []string
		want     *bool
	}{
		{"no list is allow-all", true, nil, &yes},
		{"any address", true, []string{"0.0.0.0/0"}, &yes},
		{"two halves of the internet", true, []string{"0.0.0.0/1", "128.0.0.0/1"}, &yes},
		{"private ranges only", true, []string{"192.168.0.0/16", "10.0.0.0/8"}, &no},
		{"open entry beside an unreadable one", true, []string{"not-a-cidr", "0.0.0.0/0"}, &yes},
		// Unknown must stay null: a false here would read as "restricted".
		{"restricted entry beside an unreadable one", true, []string{"10.0.0.0/8", "not-a-cidr"}, nil},
		{"only unreadable entries", true, []string{"not-a-cidr"}, nil},
		{"no load balancer, no list", false, nil, nil},
		{"no load balancer, restricted list does not apply", false, []string{"10.0.0.0/8"}, nil},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.Equal(t, tt.want, clusterAPIOpenToWorld(tt.masterLb, tt.cidrs))
		})
	}
}

func TestBothTrue(t *testing.T) {
	// Synthetic: the nine combinations of two three-valued answers.
	yes, no := true, false
	tests := []struct {
		a, b, want *bool
	}{
		{&yes, &yes, &yes},
		{&yes, &no, &no},
		{&no, &yes, &no},
		{&no, &no, &no},
		{&no, nil, &no},
		{nil, &no, &no},
		{&yes, nil, nil},
		{nil, &yes, nil},
		{nil, nil, nil},
	}
	for _, tt := range tests {
		assert.Equal(t, tt.want, bothTrue(tt.a, tt.b))
	}
}
