// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"fmt"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
)

func TestSecurityGroupCount(t *testing.T) {
	assert.Equal(t, 0, securityGroupCount(nil), "a nil TValue means no groups")
	assert.Equal(t, 0, securityGroupCount(&plugin.TValue[[]any]{}))
	assert.Equal(t, 0, securityGroupCount(&plugin.TValue[[]any]{Data: []any{}}))
	assert.Equal(t, 2, securityGroupCount(&plugin.TValue[[]any]{Data: []any{1, 2}}))
}

// securityGroupsTValue builds a resolved security-group list holding one group
// with a single ingress rule, open to the internet or not.
func securityGroupsTValue(runtime *plugin.Runtime, open bool) *plugin.TValue[[]any] {
	source := "10.0.0.0/8"
	if open {
		source = "0.0.0.0/0"
	}
	perm := &mqlAwsEc2SecuritygroupIppermission{
		MqlRuntime:  runtime,
		IpProtocol:  plugin.TValue[string]{Data: "-1", State: plugin.StateIsSet},
		FromPort:    plugin.TValue[int64]{Data: -1, State: plugin.StateIsSet},
		ToPort:      plugin.TValue[int64]{Data: -1, State: plugin.StateIsSet},
		IpRanges:    plugin.TValue[[]any]{Data: []any{source}, State: plugin.StateIsSet},
		Ipv6Ranges:  plugin.TValue[[]any]{Data: []any{}, State: plugin.StateIsSet},
		PrefixLists: plugin.TValue[[]any]{Data: []any{}, State: plugin.StateIsSet},
	}
	sg := &mqlAwsEc2Securitygroup{
		MqlRuntime:    runtime,
		IpPermissions: plugin.TValue[[]any]{Data: []any{perm}, State: plugin.StateIsSet},
	}
	return &plugin.TValue[[]any]{Data: []any{sg}, State: plugin.StateIsSet}
}

func TestOpenIngressRulesFromSecurityGroups(t *testing.T) {
	// Synthetic: two attached groups, each opening tcp/22 to one half of
	// 2.0.0.0/7, and a third rule opening tcp/443 to the second half only.
	perm := func(from, to int64, source string) *mqlAwsEc2SecuritygroupIppermission {
		return &mqlAwsEc2SecuritygroupIppermission{
			IpProtocol:  plugin.TValue[string]{Data: "tcp", State: plugin.StateIsSet},
			FromPort:    plugin.TValue[int64]{Data: from, State: plugin.StateIsSet},
			ToPort:      plugin.TValue[int64]{Data: to, State: plugin.StateIsSet},
			IpRanges:    plugin.TValue[[]any]{Data: []any{source}, State: plugin.StateIsSet},
			Ipv6Ranges:  plugin.TValue[[]any]{Data: []any{}, State: plugin.StateIsSet},
			PrefixLists: plugin.TValue[[]any]{Data: []any{}, State: plugin.StateIsSet},
		}
	}
	group := func(perms ...any) *mqlAwsEc2Securitygroup {
		return &mqlAwsEc2Securitygroup{IpPermissions: plugin.TValue[[]any]{Data: perms, State: plugin.StateIsSet}}
	}
	lower, upper, https := perm(22, 22, "2.0.0.0/8"), perm(20, 25, "3.0.0.0/8"), perm(443, 443, "3.0.0.0/8")

	open, err := openIngressRulesFromSecurityGroups(&plugin.TValue[[]any]{Data: []any{group(lower), group(upper, https)}, State: plugin.StateIsSet})
	require.NoError(t, err)
	assert.Equal(t, []any{lower, upper}, open)

	open, err = openIngressRulesFromSecurityGroups(&plugin.TValue[[]any]{Data: []any{group(lower), group(https)}, State: plugin.StateIsSet})
	require.NoError(t, err)
	assert.Empty(t, open)
}

func nullPublicAccess() *plugin.TValue[bool] {
	return &plugin.TValue[bool]{State: plugin.StateIsSet | plugin.StateIsNull}
}

// TestBuildNetworkExposureNullPublicAccess pins the safe-verdict rule: a
// public-access toggle that was never read (an Aurora cluster, which carries no
// PubliclyAccessible at all, or a detail call that was denied) must leave both
// publiclyAccessible and internetReachable null on the exposure. Reporting false
// there claims the resource is shielded from the internet on evidence nobody
// has, and silently passes an audit.
func TestBuildNetworkExposureNullPublicAccess(t *testing.T) {
	tests := []struct {
		name               string
		publiclyAccessible *plugin.TValue[bool]
		sgsOpen            bool
		noSecurityGroups   bool
		wantSgAllows       bool
	}{
		{
			name:               "null public access with no security groups",
			publiclyAccessible: nullPublicAccess(),
			noSecurityGroups:   true,
		},
		{
			name:               "null public access with a security group that allows ingress",
			publiclyAccessible: nullPublicAccess(),
			sgsOpen:            true,
			wantSgAllows:       true,
		},
		{
			name:               "null public access with a closed security group",
			publiclyAccessible: nullPublicAccess(),
		},
		{
			name:               "absent public access TValue",
			publiclyAccessible: nil,
			sgsOpen:            true,
			wantSgAllows:       true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			runtime := testRuntime()
			var sgs *plugin.TValue[[]any]
			if !tt.noSecurityGroups {
				sgs = securityGroupsTValue(runtime, tt.sgsOpen)
			}

			exposure, err := buildNetworkExposure(runtime, tt.name+"/exposure", tt.publiclyAccessible, sgs)
			require.NoError(t, err)
			require.NotNil(t, exposure)

			assert.True(t, exposure.PubliclyAccessible.IsNull(), "publiclyAccessible must stay null")
			assert.True(t, exposure.PubliclyAccessible.IsSet(), "publiclyAccessible must be marked resolved")
			assert.True(t, exposure.PublicNetworkAccess.IsNull(), "publicNetworkAccess must stay null")
			assert.True(t, exposure.PublicNetworkAccess.IsSet(), "publicNetworkAccess must be marked resolved")
			assert.True(t, exposure.InternetReachable.IsNull(), "internetReachable must stay null")
			assert.True(t, exposure.InternetReachable.IsSet(), "internetReachable must be marked resolved")

			// The security-group half of the answer was read, so it is still
			// reported even though the public-access half was not.
			assert.False(t, exposure.SecurityGroupAllowsIngress.IsNull())
			assert.Equal(t, tt.wantSgAllows, exposure.SecurityGroupAllowsIngress.Data)
		})
	}
}

// TestBuildNetworkExposureKnownPublicAccess covers the verdicts for a
// public-access toggle that was actually read.
//
// The no-security-groups case is a regression guard: an internet-facing NLB has
// no security groups (they cannot be attached after creation, and Gateway Load
// Balancers never support them), so requiring an open security-group rule
// reported every such load balancer as unreachable.
func TestBuildNetworkExposureKnownPublicAccess(t *testing.T) {
	tests := []struct {
		name                  string
		publiclyAccessible    bool
		sgsOpen               bool
		noSecurityGroups      bool
		wantInternetReachable bool
		wantSgAllows          bool
	}{
		{
			name:                  "private resource with an open group is not reachable",
			publiclyAccessible:    false,
			sgsOpen:               true,
			wantInternetReachable: false,
			wantSgAllows:          true,
		},
		{
			name:                  "public resource with an open group is reachable",
			publiclyAccessible:    true,
			sgsOpen:               true,
			wantInternetReachable: true,
			wantSgAllows:          true,
		},
		{
			name:                  "public resource whose group is closed is not reachable",
			publiclyAccessible:    true,
			sgsOpen:               false,
			wantInternetReachable: false,
			wantSgAllows:          false,
		},
		{
			name:                  "public load balancer with no security groups is reachable",
			publiclyAccessible:    true,
			noSecurityGroups:      true,
			wantInternetReachable: true,
			wantSgAllows:          false,
		},
		{
			name:                  "private resource with no security groups is not reachable",
			publiclyAccessible:    false,
			noSecurityGroups:      true,
			wantInternetReachable: false,
			wantSgAllows:          false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			runtime := testRuntime()
			var sgs *plugin.TValue[[]any]
			if !tt.noSecurityGroups {
				sgs = securityGroupsTValue(runtime, tt.sgsOpen)
			}

			exposure, err := buildNetworkExposure(runtime, tt.name+"/exposure", knownPublicAccess(tt.publiclyAccessible), sgs)
			require.NoError(t, err)
			require.NotNil(t, exposure)

			assert.False(t, exposure.PubliclyAccessible.IsNull(), "a read toggle is never null")
			assert.Equal(t, tt.publiclyAccessible, exposure.PubliclyAccessible.Data)
			assert.False(t, exposure.PublicNetworkAccess.IsNull(), "a read toggle is never null")
			assert.Equal(t, tt.publiclyAccessible, exposure.PublicNetworkAccess.Data)
			assert.False(t, exposure.InternetReachable.IsNull(), "a read toggle yields a verdict")
			assert.Equal(t, tt.wantInternetReachable, exposure.InternetReachable.Data)
			assert.Equal(t, tt.wantSgAllows, exposure.SecurityGroupAllowsIngress.Data)
			assert.Len(t, exposure.OpenIngressRules.Data, map[bool]int{true: 1, false: 0}[tt.wantSgAllows])
		})
	}
}

func TestPublicAccessIsUnknown(t *testing.T) {
	assert.True(t, publicAccessIsUnknown(nil), "an absent TValue is unknown")
	assert.True(t, publicAccessIsUnknown(&plugin.TValue[bool]{State: plugin.StateIsSet | plugin.StateIsNull}))
	assert.True(t, publicAccessIsUnknown(&plugin.TValue[bool]{Data: true, State: plugin.StateIsSet | plugin.StateIsNull}),
		"a null state wins over whatever the zero-value data says")
	assert.False(t, publicAccessIsUnknown(knownPublicAccess(false)))
	assert.False(t, publicAccessIsUnknown(knownPublicAccess(true)))
}

func TestCidrsAdmitInternet(t *testing.T) {
	// All cases are synthetic CIDR arithmetic on documentation-range addresses
	// (RFC 5737, RFC 3849), not data from a live cluster. The empty-list case
	// follows EKS's documented default of publicAccessCidrs = 0.0.0.0/0.
	tests := []struct {
		name  string
		cidrs []any
		want  bool
	}{
		{"empty list, EKS applies 0.0.0.0/0", nil, true},
		{"IPv4 default", []any{"0.0.0.0/0"}, true},
		{"IPv6 default alongside a narrow range", []any{"203.0.113.0/24", "::/0"}, true},
		{"IPv6 default written as ::0/0", []any{"::0/0"}, true},
		{"whitespace-padded default", []any{" 0.0.0.0/0 "}, true},
		{"unparseable entry", []any{"not-a-cidr"}, true},
		{"unparseable entry beside a narrow range", []any{"203.0.113.7/32", "0.0.0.0"}, true},
		{"IPv4 halves", []any{"128.0.0.0/1", "0.0.0.0/1"}, true},
		{"IPv6 halves", []any{"::/1", "8000::/1"}, true},
		{"IPv4 quarters with an overlap", []any{"0.0.0.0/2", "64.0.0.0/2", "0.0.0.0/1", "128.0.0.0/2", "192.0.0.0/2"}, true},
		{"unmasked host bits", []any{"10.1.2.3/0"}, true},
		{"IPv4-mapped IPv6 default", []any{"::ffff:0.0.0.0/96"}, true},
		{"single address", []any{"203.0.113.7/32"}, false},
		// Synthetic: half the address space used to read closed because it is
		// not all of it; netx counts it as admitting the internet.
		{"lower IPv4 half only", []any{"0.0.0.0/1"}, true},
		{"upper IPv6 half only, outside 2000::/3", []any{"8000::/1"}, false},
		{"broad but not total", []any{"0.0.0.0/8", "10.0.0.0/8"}, false},
		{"aligned /7", []any{"52.0.0.0/7"}, true},
		{"lone public /8", []any{"52.0.0.0/8"}, false},
		{"aligned IPv6 /11", []any{"2600::/11"}, true},
		{"lower /9s of 224 /8s, half the IPv4 internet", lowerNines(224), true},
		{"lower /9s of 223 /8s, short of half", lowerNines(223), false},
		// Synthetic: one address short of everything used to read closed; netx
		// counts it as admitting the internet.
		{"halves missing one address", []any{"0.0.0.0/1", "128.0.0.0/2", "192.0.0.0/3", "224.0.0.0/4", "240.0.0.0/5", "248.0.0.0/6", "252.0.0.0/7", "254.0.0.0/8", "255.0.0.0/9", "255.128.0.0/10", "255.192.0.0/11", "255.224.0.0/12", "255.240.0.0/13", "255.248.0.0/14", "255.252.0.0/15", "255.254.0.0/16", "255.255.0.0/17", "255.255.128.0/18", "255.255.192.0/19", "255.255.224.0/20", "255.255.240.0/21", "255.255.248.0/22", "255.255.252.0/23", "255.255.254.0/24", "255.255.255.0/25", "255.255.255.128/26", "255.255.255.192/27", "255.255.255.224/28", "255.255.255.240/29", "255.255.255.248/30", "255.255.255.252/31", "255.255.255.254/32"}, true},
		{"IPv4 and IPv6 blocks do not combine", []any{"52.0.0.0/8", "2600::/12"}, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.Equal(t, tt.want, cidrsAdmitInternet(tt.cidrs))
		})
	}
}

// lowerNines returns the lower /9 of each of the first n IPv4 /8s. No two are
// adjacent, so no aligned /7 forms and only their total counts.
func lowerNines(n int) []any {
	res := make([]any, 0, n)
	for i := range n {
		res = append(res, fmt.Sprintf("%d.0.0.0/9", i))
	}
	return res
}

// eksClusterForExposure builds a cluster with every field exposure() reads
// already resolved, so no AWS call is made.
func eksClusterForExposure(runtime *plugin.Runtime, publicAccess *plugin.TValue[bool], cidrs []any, sgs *plugin.TValue[[]any]) *mqlAwsEksCluster {
	c := &mqlAwsEksCluster{MqlRuntime: runtime}
	c.Arn = plugin.TValue[string]{Data: "arn:aws:eks:us-east-1:000000000000:cluster/test", State: plugin.StateIsSet}
	c.EndpointPublicAccess = *publicAccess
	c.PublicAccessCidrs = plugin.TValue[[]any]{Data: cidrs, State: plugin.StateIsSet}
	if sgs == nil {
		sgs = &plugin.TValue[[]any]{Data: []any{}, State: plugin.StateIsSet}
	}
	c.ClusterSecurityGroups = *sgs
	return c
}

// TestEksClusterExposure pins that the public endpoint's verdict follows
// publicAccessCidrs and not the cluster security groups, which apply only to
// the private endpoint.
func TestEksClusterExposure(t *testing.T) {
	// All cases are synthetic combinations of endpoint access, public access
	// CIDRs and security group state, using documentation-range addresses;
	// none is captured from a live cluster.
	tests := []struct {
		name                  string
		publicAccess          bool
		cidrs                 []any
		sgsOpen               *bool
		wantInternetReachable bool
		wantSgAllows          bool
	}{
		{
			name:                  "public endpoint restricted to one address is not reachable",
			publicAccess:          true,
			cidrs:                 []any{"203.0.113.7/32"},
			wantInternetReachable: false,
		},
		{
			name:                  "public endpoint open to the internet behind a closed security group is reachable",
			publicAccess:          true,
			cidrs:                 []any{"0.0.0.0/0"},
			sgsOpen:               new(false),
			wantInternetReachable: true,
		},
		{
			name:                  "public endpoint open over IPv6 is reachable",
			publicAccess:          true,
			cidrs:                 []any{"::/0"},
			wantInternetReachable: true,
		},
		{
			name:                  "restricted public endpoint with a world-open security group is not reachable",
			publicAccess:          true,
			cidrs:                 []any{"203.0.113.0/24"},
			sgsOpen:               new(true),
			wantInternetReachable: false,
			wantSgAllows:          true,
		},
		{
			name:                  "public endpoint with no CIDRs listed is reachable",
			publicAccess:          true,
			cidrs:                 []any{},
			wantInternetReachable: true,
		},
		{
			name:                  "private-only endpoint is not reachable",
			publicAccess:          false,
			cidrs:                 []any{"0.0.0.0/0"},
			sgsOpen:               new(true),
			wantInternetReachable: false,
			wantSgAllows:          true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			runtime := testRuntime()
			var sgs *plugin.TValue[[]any]
			if tt.sgsOpen != nil {
				sgs = securityGroupsTValue(runtime, *tt.sgsOpen)
			}
			cluster := eksClusterForExposure(runtime, knownPublicAccess(tt.publicAccess), tt.cidrs, sgs)

			exposure, err := cluster.exposure()
			require.NoError(t, err)
			require.NotNil(t, exposure)

			assert.Equal(t, tt.publicAccess, exposure.PubliclyAccessible.Data)
			assert.False(t, exposure.InternetReachable.IsNull())
			assert.Equal(t, tt.wantInternetReachable, exposure.InternetReachable.Data)
			assert.Equal(t, tt.wantSgAllows, exposure.SecurityGroupAllowsIngress.Data)
		})
	}
}

func TestEksClusterExposureNullPublicAccess(t *testing.T) {
	runtime := testRuntime()
	cluster := eksClusterForExposure(runtime, nullPublicAccess(), []any{"0.0.0.0/0"}, nil)

	exposure, err := cluster.exposure()
	require.NoError(t, err)
	assert.True(t, exposure.PubliclyAccessible.IsNull())
	assert.True(t, exposure.InternetReachable.IsNull())
}

func TestSagemakerNotebookExposure(t *testing.T) {
	// Synthetic: the two directInternetAccess settings.
	notebook := func(runtime *plugin.Runtime, name string, direct bool, sgs *plugin.TValue[[]any]) *mqlAwsSagemakerNotebookinstance {
		details := &mqlAwsSagemakerNotebookinstancedetails{
			MqlRuntime:           runtime,
			DirectInternetAccess: plugin.TValue[bool]{Data: direct, State: plugin.StateIsSet},
			Subnet:               plugin.TValue[*mqlAwsVpcSubnet]{State: plugin.StateIsSet | plugin.StateIsNull},
			SecurityGroups:       *sgs,
		}
		return &mqlAwsSagemakerNotebookinstance{
			MqlRuntime: runtime,
			Arn:        plugin.TValue[string]{Data: "arn:aws:sagemaker:us-east-1:123456789012:notebook-instance/" + name, State: plugin.StateIsSet},
			Details:    plugin.TValue[*mqlAwsSagemakerNotebookinstancedetails]{Data: details, State: plugin.StateIsSet},
		}
	}

	runtime := testRuntime()
	exposure, err := notebook(runtime, "direct", true, securityGroupsTValue(runtime, false)).exposure()
	require.NoError(t, err)
	assert.True(t, exposure.InternetReachable.IsNull(), "direct internet access says nothing about inbound reachability")
	assert.True(t, exposure.PubliclyAccessible.IsNull())

	exposure, err = notebook(runtime, "vpc-closed", false, securityGroupsTValue(runtime, false)).exposure()
	require.NoError(t, err)
	assert.False(t, exposure.InternetReachable.IsNull())
	assert.False(t, exposure.InternetReachable.Data, "no security group rule admits the internet")

	exposure, err = notebook(runtime, "vpc-open", false, securityGroupsTValue(runtime, true)).exposure()
	require.NoError(t, err)
	assert.True(t, exposure.InternetReachable.IsNull(), "an open security group in a subnet that could not be read")
}

func TestPortSourcesProtocolNumbers(t *testing.T) {
	// Synthetic: security group rules written with IANA numbers.
	assert.NotEmpty(t, portSources([]portRule{newPortRule("6", 443, 443, []string{"0.0.0.0/0"})}, tcpPorts(443)[0]))
	udp := servicePort{protocol: "udp", port: 53}
	assert.NotEmpty(t, portSources([]portRule{newPortRule("17", 53, 53, []string{"0.0.0.0/0"})}, udp))
	assert.Empty(t, portSources([]portRule{newPortRule("17", 443, 443, []string{"0.0.0.0/0"})}, tcpPorts(443)[0]),
		"a UDP rule does not cover a TCP port")
	assert.Empty(t, portSources([]portRule{newPortRule("47", -1, -1, []string{"0.0.0.0/0"})}, tcpPorts(443)[0]),
		"GRE is a known protocol other than TCP")
	assert.NotEmpty(t, portSources([]portRule{newPortRule("300", -1, -1, []string{"0.0.0.0/0"})}, tcpPorts(443)[0]),
		"a protocol that cannot be read counts as covering the port")
	assert.NotEmpty(t, portSources([]portRule{newPortRule("sctp-ish", -1, -1, []string{"0.0.0.0/0"})}, tcpPorts(443)[0]))
}

// Every case below is Synthetic: rule sets and subnets built to cover one
// step of the service-port, route and network ACL checks; no target showed
// them.

func tcpRule(from, to int64, sources ...string) portRule {
	return newPortRule("tcp", from, to, sources)
}

func TestPortSourcesAndServiceIngressRules(t *testing.T) {
	pg := tcpPorts(5432)
	cases := []struct {
		name  string
		rules []portRule
		ports []servicePort
		open  bool
	}{
		{"split halves on the service port", []portRule{tcpRule(5432, 5432, "4.0.0.0/8"), tcpRule(5432, 5432, "5.0.0.0/8")}, pg, true},
		{"split halves on different ports", []portRule{tcpRule(5432, 5432, "4.0.0.0/8"), tcpRule(22, 22, "5.0.0.0/8")}, pg, false},
		{"a range plus a single port", []portRule{tcpRule(5000, 6000, "4.0.0.0/8"), tcpRule(5432, 5432, "5.0.0.0/8")}, pg, true},
		{"all traffic plus one port", []portRule{newPortRule("-1", -1, -1, []string{"4.0.0.0/8"}), tcpRule(5432, 5432, "5.0.0.0/8")}, pg, true},
		{"a lone /8", []portRule{tcpRule(5432, 5432, "4.0.0.0/8")}, pg, false},
		{"open on another port only", []portRule{tcpRule(22, 22, "0.0.0.0/0")}, pg, false},
		{"open on another port, service port unknown", []portRule{tcpRule(22, 22, "0.0.0.0/0")}, nil, true},
		{"udp rule does not open a tcp port", []portRule{newPortRule("udp", 5432, 5432, []string{"0.0.0.0/0"})}, pg, false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got := serviceIngressRules(true, c.rules, c.ports)
			assert.Equal(t, c.open, len(got) > 0)
		})
	}

	t.Run("no security group lets every source reach the service port", func(t *testing.T) {
		got := serviceIngressRules(false, nil, pg)
		require.Len(t, got, 2)
		assert.Equal(t, int64(5432), got[0].fromPort)
		assert.Equal(t, "0.0.0.0/0", got[0].source)
		assert.Equal(t, "::/0", got[1].source)
	})
	t.Run("a resource serving no port is not reached", func(t *testing.T) {
		assert.Empty(t, serviceIngressRules(false, nil, []servicePort{}))
	})
}

func TestTcpPorts(t *testing.T) {
	assert.Equal(t, []servicePort{{protocol: "tcp", port: 443}}, tcpPorts(443, 0, 70000))
	assert.Nil(t, tcpPorts(0), "no usable port leaves the ports unknown")
	assert.Nil(t, portsOf(&plugin.TValue[int64]{State: plugin.StateIsSet | plugin.StateIsNull}))
	assert.Equal(t, tcpPorts(3306), portsOf(&plugin.TValue[int64]{Data: 3306, State: plugin.StateIsSet}))
}

func TestListenerServicePorts(t *testing.T) {
	v2 := func(port float64, protocol string) any { return map[string]any{"Port": port, "Protocol": protocol} }
	classic := map[string]any{"Listener": map[string]any{"LoadBalancerPort": 80.0, "Protocol": "HTTP"}}

	assert.Equal(t, []servicePort{{"tcp", 80}}, listenerServicePorts([]any{classic}))
	assert.Equal(t, []servicePort{{"tcp", 443}, {"udp", 53}}, listenerServicePorts([]any{v2(443, "HTTPS"), v2(53, "UDP")}))
	assert.Equal(t, []servicePort{{"udp", 443}}, listenerServicePorts([]any{v2(443, "QUIC")}))
	assert.Equal(t, []servicePort{{"tcp", 443}, {"udp", 443}}, listenerServicePorts([]any{v2(443, "TCP_QUIC")}))
	assert.Equal(t, []servicePort{{"tcp", 53}, {"udp", 53}}, listenerServicePorts([]any{v2(53, "TCP_UDP")}))
	assert.Nil(t, listenerServicePorts([]any{v2(443, "HTTPS"), v2(6081, "GENEVE")}), "a protocol not on the list leaves the ports unknown")
	assert.Nil(t, listenerServicePorts([]any{map[string]any{"Protocol": "TCP"}}), "a listener without a port leaves the ports unknown")
	assert.Equal(t, []servicePort{}, listenerServicePorts(nil), "no listener serves nothing")
}

func TestServiceSubnetsReachable(t *testing.T) {
	ingress := serviceIngressRules(false, nil, tcpPorts(443))
	allowAll := []naclIngressRule{{ruleNumber: 100, allow: true, public: true, protocol: "-1", cidr: "0.0.0.0/0", allPorts: true}}
	denyHttps := []naclIngressRule{
		{ruleNumber: 90, allow: false, public: true, protocol: "6", cidr: "0.0.0.0/0", fromPort: 443, toPort: 443},
		{ruleNumber: 100, allow: true, public: true, protocol: "-1", cidr: "0.0.0.0/0", allPorts: true},
	}
	subnet := func(v4 tribool, naclRead bool, nacl []naclIngressRule) ingressCandidate {
		return ingressCandidate{publicIpv4: true, hasIpv6: true, routesIpv4: v4, routesIpv6: triFalse, naclRead: naclRead, naclRules: nacl, rules: ingress}
	}

	assert.Equal(t, triTrue, serviceSubnetsReachable([]ingressCandidate{subnet(triTrue, true, allowAll)}, true))
	assert.Equal(t, triFalse, serviceSubnetsReachable([]ingressCandidate{subnet(triFalse, true, allowAll)}, true),
		"a public IP in a subnet without an internet gateway route is not reached")
	assert.Equal(t, triFalse, serviceSubnetsReachable([]ingressCandidate{subnet(triTrue, true, denyHttps)}, true),
		"the network ACL denies the service port")
	assert.Equal(t, triUnknown, serviceSubnetsReachable([]ingressCandidate{subnet(triUnknown, true, allowAll)}, true),
		"an unread route table leaves it unknown")
	assert.Equal(t, triUnknown, serviceSubnetsReachable([]ingressCandidate{subnet(triTrue, false, nil)}, true),
		"an unread network ACL leaves it unknown")
	assert.Equal(t, triTrue, serviceSubnetsReachable([]ingressCandidate{subnet(triFalse, true, allowAll), subnet(triTrue, true, allowAll)}, true),
		"any public subnet the resource may sit in")
	assert.Equal(t, triUnknown, serviceSubnetsReachable(nil, true), "no subnet places the resource nowhere")
	assert.Equal(t, triUnknown, serviceSubnetsReachable([]ingressCandidate{subnet(triFalse, true, allowAll)}, false),
		"a subnet that did not resolve may be the public one")
	assert.Equal(t, triTrue, serviceSubnetsReachable([]ingressCandidate{subnet(triTrue, true, allowAll)}, false),
		"a reachable subnet decides it whatever else is missing")
}

func TestSubnetListComplete(t *testing.T) {
	assert.True(t, subnetListComplete(2, 2))
	assert.False(t, subnetListComplete(1, 2), "a skipped subnet makes the list incomplete")
	assert.True(t, subnetListComplete(0, 0))
}

func TestNeptuneClusterExposure(t *testing.T) {
	instance := func(public plugin.TValue[bool]) any {
		return &mqlAwsNeptuneInstance{PubliclyAccessible: public}
	}
	yes := plugin.TValue[bool]{Data: true, State: plugin.StateIsSet}
	no := plugin.TValue[bool]{State: plugin.StateIsSet}
	null := plugin.TValue[bool]{State: plugin.StateIsSet | plugin.StateIsNull}
	// Synthetic: the combinations of instance settings a cluster can have.
	for _, tc := range []struct {
		name          string
		members       []any
		memberIDs     []string
		open          bool
		wantPublic    bool
		wantReachable bool
		wantNull      bool
	}{
		{"private instances", []any{instance(no), instance(no)}, []string{"a", "b"}, true, false, false, false},
		{"one public instance behind an open group", []any{instance(no), instance(yes)}, []string{"a", "b"}, true, true, true, false},
		{"public instance behind a closed group", []any{instance(yes)}, []string{"a"}, false, true, false, false},
		{"no instances", []any{}, nil, true, false, false, false},
		{"instance not found", []any{instance(no)}, []string{"a", "b"}, true, false, false, true},
		{"instance does not say", []any{instance(no), instance(null)}, []string{"a", "b"}, true, false, false, true},
		{"public instance settles it", []any{instance(yes)}, []string{"a", "b"}, true, true, true, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rt := testRuntime()
			c := &mqlAwsNeptuneCluster{MqlRuntime: rt}
			c.Arn = setString("arn:aws:rds:us-east-1:123456789012:cluster:graph")
			c.Members = plugin.TValue[[]any]{Data: tc.members, State: plugin.StateIsSet}
			c.cacheMemberIdentifiers = tc.memberIDs
			c.SecurityGroups = *securityGroupsTValue(rt, tc.open)
			got, err := c.exposure()
			require.NoError(t, err)
			assert.Equal(t, tc.wantPublic, got.PubliclyAccessible.Data)
			assert.Equal(t, tc.wantNull, got.PubliclyAccessible.IsNull())
			assert.Equal(t, tc.wantReachable, got.InternetReachable.Data)
			assert.Equal(t, tc.wantNull, got.InternetReachable.IsNull())
		})
	}
}
