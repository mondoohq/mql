// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"encoding/json"
	"errors"
	"testing"

	"github.com/IBM/vpc-go-sdk/vpcv1"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
)

// unmarshal runs the SDK's own unmarshaller, so the tests see the concrete
// variant types the API produces rather than hand-built structs.
func unmarshal[T any](t *testing.T, doc string, fn func(map[string]json.RawMessage, any) error) *T {
	t.Helper()
	var raw map[string]json.RawMessage
	require.NoError(t, json.Unmarshal([]byte(doc), &raw))
	var out *T
	require.NoError(t, fn(raw, &out))
	return out
}

func TestDecodeSecurityGroupRulesAllVariants(t *testing.T) {
	sg := unmarshal[vpcv1.SecurityGroup](t, `{
		"id": "sg-1", "name": "web", "crn": "crn:sg-1",
		"rules": [
			{"id": "r1", "direction": "inbound", "ip_version": "ipv4", "protocol": "tcp",
			 "port_min": 22, "port_max": 22, "remote": {"cidr_block": "0.0.0.0/0"}},
			{"id": "r2", "direction": "inbound", "ip_version": "ipv4", "protocol": "icmp",
			 "type": 8, "code": 0, "remote": {"address": "203.0.113.5"}},
			{"id": "r3", "direction": "outbound", "ip_version": "ipv4", "protocol": "all",
			 "remote": {"id": "sg-2", "crn": "crn:sg-2", "name": "db"}}
		]}`, vpcv1.UnmarshalSecurityGroup)

	rules, err := decodeSecurityGroupRules(sg.Rules)
	require.NoError(t, err)
	require.Len(t, rules, 3)

	assert.Equal(t, "tcp", rules[0].Protocol)
	assert.Equal(t, int64(22), *rules[0].PortMin)
	assert.Equal(t, int64(22), *rules[0].PortMax)
	assert.Equal(t, "0.0.0.0/0", rules[0].Remote.CIDRBlock)

	assert.Equal(t, "icmp", rules[1].Protocol)
	assert.Equal(t, int64(8), *rules[1].Type)
	assert.Equal(t, int64(0), *rules[1].Code)
	assert.Nil(t, rules[1].PortMin, "an ICMP rule has no port range")
	assert.Equal(t, "203.0.113.5", rules[1].Remote.Address)

	assert.Equal(t, "all", rules[2].Protocol)
	assert.Equal(t, "outbound", rules[2].Direction)
	assert.Equal(t, "sg-2", rules[2].Remote.ID)
	assert.Empty(t, rules[2].Remote.CIDRBlock)
}

func TestSecurityGroupRuleArgsKeepAbsentPortsNull(t *testing.T) {
	args := securityGroupRuleArgs("k", securityGroupRule{Protocol: "all", Direction: "inbound"})
	// A rule over all ports has no range: null, not 0, so "portMin == 0"
	// cannot be mistaken for a real port.
	assert.Nil(t, args["portMin"].Value)
	assert.Nil(t, args["portMax"].Value)
	assert.Nil(t, args["icmpType"].Value)
}

func TestNetworkACLRuleDecode(t *testing.T) {
	acl := unmarshal[vpcv1.NetworkACL](t, `{
		"id": "acl-1", "name": "default", "crn": "crn:acl-1",
		"rules": [
			{"id": "a1", "name": "allow-ssh", "action": "allow", "direction": "inbound", "ip_version": "ipv4",
			 "protocol": "tcp", "source": "0.0.0.0/0", "destination": "0.0.0.0/0",
			 "source_port_min": 1, "source_port_max": 65535, "destination_port_min": 22, "destination_port_max": 22,
			 "created_at": "2026-01-01T00:00:00Z", "href": "h"},
			{"id": "a2", "name": "deny-all", "action": "deny", "direction": "inbound", "ip_version": "ipv4",
			 "protocol": "all", "source": "0.0.0.0/0", "destination": "0.0.0.0/0",
			 "created_at": "2026-01-01T00:00:00Z", "href": "h"}
		]}`, vpcv1.UnmarshalNetworkACL)

	var rules []networkACLRule
	for _, r := range acl.Rules {
		var nr networkACLRule
		require.NoError(t, asJSON(r, &nr))
		rules = append(rules, nr)
	}
	require.Len(t, rules, 2)
	assert.Equal(t, "allow", rules[0].Action)
	assert.Equal(t, int64(22), *rules[0].DestinationPortMin)
	assert.Equal(t, "deny", rules[1].Action)
	assert.Nil(t, rules[1].DestinationPortMin)
}

func TestInstanceArgs(t *testing.T) {
	i := unmarshal[vpcv1.Instance](t, `{
		"id": "i-1", "crn": "crn:i-1", "name": "web-1", "status": "running",
		"enable_secure_boot": true, "confidential_compute_mode": "disabled",
		"metadata_service": {"enabled": true, "protocol": "https", "response_hop_limit": 1},
		"profile": {"name": "bx2-2x8", "href": "h"}, "memory": 8,
		"vcpu": {"architecture": "amd64", "count": 2, "manufacturer": "intel"},
		"zone": {"name": "us-south-1", "href": "h"}
	}`, vpcv1.UnmarshalInstance)

	args := instanceArgs("us-south", *i, nil)
	assert.Equal(t, "ibm.vpc.instance/crn:i-1", args["__id"].Value)
	assert.Equal(t, true, args["enableSecureBoot"].Value)
	assert.Equal(t, true, args["metadataServiceEnabled"].Value)
	assert.Equal(t, "https", args["metadataServiceProtocol"].Value)
	assert.Equal(t, int64(1), args["metadataServiceResponseHopLimit"].Value)
	assert.Equal(t, int64(2), args["vcpuCount"].Value)
	assert.Equal(t, "bx2-2x8", args["profile"].Value)
	assert.Equal(t, "us-south-1", args["zone"].Value)
}

func TestInstanceArgsHealthAndPrivateIPs(t *testing.T) {
	// Synthetic: an instance on network attachments, which also lists a
	// read-only network interface repeating the attachment.
	i := unmarshal[vpcv1.Instance](t, `{
		"id": "i-1", "crn": "crn:i-1", "health_state": "degraded",
		"primary_network_attachment": {"id": "att-1", "name": "a",
			"primary_ip": {"address": "10.240.0.4", "href": "h", "id": "ip-1", "name": "n", "resource_type": "subnet_reserved_ip"},
			"subnet": {"id": "sn-1", "crn": "crn:sn-1", "href": "h", "name": "s", "resource_type": "subnet"},
			"virtual_network_interface": {"id": "vni-1", "name": "v"}},
		"network_attachments": [
			{"id": "att-1", "name": "a",
			 "primary_ip": {"address": "10.240.0.4", "href": "h", "id": "ip-1", "name": "n", "resource_type": "subnet_reserved_ip"},
			 "subnet": {"id": "sn-1", "crn": "crn:sn-1", "href": "h", "name": "s", "resource_type": "subnet"},
			 "virtual_network_interface": {"id": "vni-1", "name": "v"}},
			{"id": "att-2", "name": "b",
			 "primary_ip": {"address": "10.240.64.9", "href": "h", "id": "ip-2", "name": "n", "resource_type": "subnet_reserved_ip"},
			 "subnet": {"id": "sn-2", "crn": "crn:sn-2", "href": "h", "name": "s", "resource_type": "subnet"},
			 "virtual_network_interface": {"id": "vni-2", "name": "v"}}
		],
		"network_interfaces": [{"id": "att-1", "name": "a",
			"primary_ip": {"address": "10.240.0.4", "href": "h", "id": "ip-1", "name": "n", "resource_type": "subnet_reserved_ip"},
			"subnet": {"id": "sn-1", "crn": "crn:sn-1", "href": "h", "name": "s", "resource_type": "subnet"}}]
	}`, vpcv1.UnmarshalInstance)

	subnets, ips := instanceSubnetsAndIPs(*i)
	assert.Equal(t, []string{"sn-1", "sn-2"}, subnets, "each subnet once")
	assert.Equal(t, []string{"10.240.0.4", "10.240.64.9"}, ips, "each address once")

	args := instanceArgs("us-south", *i, ips)
	assert.Equal(t, "degraded", args["healthState"].Value)
	assert.Equal(t, []any{"10.240.0.4", "10.240.64.9"}, args["privateIpAddresses"].Value)

	// Synthetic: an interface without a subnet or address adds nothing.
	subnets, ips = instanceSubnetsAndIPs(vpcv1.Instance{NetworkInterfaces: []vpcv1.NetworkInterfaceInstanceContextReference{{}}})
	assert.Empty(t, subnets)
	assert.Empty(t, ips)
	empty := instanceArgs("us-south", vpcv1.Instance{}, nil)
	assert.Equal(t, []any{}, empty["privateIpAddresses"].Value)
}

func TestInstanceArgsWithoutMetadataService(t *testing.T) {
	args := instanceArgs("us-south", vpcv1.Instance{}, nil)
	// An absent metadata service block is null, not "disabled".
	assert.Nil(t, args["metadataServiceEnabled"].Value)
	assert.Nil(t, args["enableSecureBoot"].Value)
	assert.Nil(t, args["createdAt"].Value)
	// An absent profile, image, or metadata service is null, not "".
	assert.Nil(t, args["profile"].Value)
	assert.Nil(t, args["image"].Value)
	assert.Nil(t, args["metadataServiceProtocol"].Value)
}

func TestInstanceInterfaceIDs(t *testing.T) {
	legacy := unmarshal[vpcv1.Instance](t, `{
		"id": "i-1",
		"primary_network_interface": {"id": "nic-1", "name": "eth0"},
		"network_interfaces": [{"id": "nic-1", "name": "eth0"}, {"id": "nic-2", "name": "eth1"}],
		"network_attachments": []
	}`, vpcv1.UnmarshalInstance)
	assert.ElementsMatch(t, []string{"nic-1", "nic-1", "nic-2"}, instanceInterfaceIDs(*legacy))

	attached := unmarshal[vpcv1.Instance](t, `{
		"id": "i-2",
		"primary_network_attachment": {"id": "att-1", "name": "a", "virtual_network_interface": {"id": "vni-1", "name": "v"}},
		"network_attachments": [{"id": "att-1", "name": "a", "virtual_network_interface": {"id": "vni-1", "name": "v"}}],
		"network_interfaces": [{"id": "att-1", "name": "a"}]
	}`, vpcv1.UnmarshalInstance)
	ids := instanceInterfaceIDs(*attached)
	assert.Contains(t, ids, "vni-1", "security groups and floating IPs target the virtual network interface")
	assert.Contains(t, ids, "att-1")

	assert.Empty(t, instanceInterfaceIDs(vpcv1.Instance{}))
}

func TestSecurityGroupTargetIDs(t *testing.T) {
	sg := unmarshal[vpcv1.SecurityGroup](t, `{
		"id": "sg-1", "rules": [],
		"targets": [
			{"id": "nic-1", "name": "eth0", "resource_type": "network_interface"},
			{"id": "vni-1", "name": "v", "resource_type": "virtual_network_interface", "crn": "crn:vni-1"},
			{"id": "lb-1", "name": "lb", "crn": "crn:lb-1"}
		]}`, vpcv1.UnmarshalSecurityGroup)
	ids, err := securityGroupTargetIDs(sg.Targets)
	require.NoError(t, err)
	assert.Equal(t, []string{"nic-1", "vni-1", "lb-1"}, ids)
}

func TestFloatingIPTargetID(t *testing.T) {
	f := unmarshal[vpcv1.FloatingIP](t, `{
		"id": "fip-1", "address": "198.51.100.7",
		"target": {"id": "vni-1", "name": "v", "resource_type": "virtual_network_interface", "crn": "crn:vni-1"}
	}`, vpcv1.UnmarshalFloatingIP)
	var target targetRef
	require.NoError(t, asJSON(f.Target, &target))
	assert.Equal(t, "vni-1", target.ID)
	assert.Equal(t, "virtual_network_interface", target.ResourceType)
}

// sgRule builds a security group rule resource as rules() creates it.
func sgRule(direction, protocol string, portMin, portMax *int64, cidr string) *mqlIbmVpcSecurityGroupRule {
	r := &mqlIbmVpcSecurityGroupRule{}
	r.Direction = plugin.TValue[string]{Data: direction, State: plugin.StateIsSet}
	r.Protocol = plugin.TValue[string]{Data: protocol, State: plugin.StateIsSet}
	r.PortMin = plugin.TValue[int64]{State: plugin.StateIsSet | plugin.StateIsNull}
	r.PortMax = plugin.TValue[int64]{State: plugin.StateIsSet | plugin.StateIsNull}
	if portMin != nil {
		r.PortMin = plugin.TValue[int64]{Data: *portMin, State: plugin.StateIsSet}
	}
	if portMax != nil {
		r.PortMax = plugin.TValue[int64]{Data: *portMax, State: plugin.StateIsSet}
	}
	r.RemoteCidr = plugin.TValue[string]{Data: cidr, State: plugin.StateIsSet}
	return r
}

func TestOpenIngressRulesOf(t *testing.T) {
	p22, p443 := int64(22), int64(443)
	// Synthetic: SSH open to the world, HTTPS open only to a private range,
	// and an outbound rule to anywhere, which does not count.
	ssh := sgRule("inbound", "tcp", &p22, &p22, "0.0.0.0/0")
	https := sgRule("inbound", "tcp", &p443, &p443, "10.0.0.0/8")
	egress := sgRule("outbound", "all", nil, nil, "0.0.0.0/0")
	assert.Equal(t, []any{ssh}, openIngressRulesOf([]any{https, egress, ssh}))

	// Synthetic: two halves of the address space on the same port open it.
	lo := sgRule("inbound", "tcp", &p443, &p443, "0.0.0.0/1")
	hi := sgRule("inbound", "tcp", &p443, &p443, "128.0.0.0/1")
	assert.Equal(t, []any{lo, hi}, openIngressRulesOf([]any{lo, hi}))

	assert.Equal(t, []any{}, openIngressRulesOf([]any{https, egress}))
	assert.Equal(t, []any{}, openIngressRulesOf(nil))
}

func TestOpenInboundRuleIndexes(t *testing.T) {
	// Synthetic: 4.0.0.0/8 and 5.0.0.0/8 make up the aligned /7 4.0.0.0/7,
	// which admits the internet; either /8 alone does not.
	tcp := func(min, max int64, cidr string) inboundPortRule { return newInboundPortRule("tcp", min, max, cidr) }
	cases := []struct {
		name  string
		rules []inboundPortRule
		want  []int
	}{
		{"split halves on the same port", []inboundPortRule{tcp(22, 22, "4.0.0.0/8"), tcp(22, 22, "5.0.0.0/8")}, []int{0, 1}},
		{"split halves on different ports", []inboundPortRule{tcp(22, 22, "4.0.0.0/8"), tcp(443, 443, "5.0.0.0/8")}, []int{}},
		{"a range plus a single port", []inboundPortRule{tcp(20, 30, "4.0.0.0/8"), tcp(22, 22, "5.0.0.0/8")}, []int{0, 1}},
		{"all ports plus one port", []inboundPortRule{newInboundPortRule("all", -1, -1, "4.0.0.0/8"), tcp(443, 443, "5.0.0.0/8")}, []int{0, 1}},
		{"tcp with null ports plus one port", []inboundPortRule{tcp(-1, -1, "4.0.0.0/8"), tcp(443, 443, "5.0.0.0/8")}, []int{0, 1}},
		{"icmp_tcp_udp covers tcp", []inboundPortRule{newInboundPortRule("icmp_tcp_udp", -1, -1, "4.0.0.0/8"), tcp(443, 443, "5.0.0.0/8")}, []int{0, 1}},
		{"a lone /8", []inboundPortRule{tcp(22, 22, "4.0.0.0/8")}, []int{}},
		{"split halves on different protocols", []inboundPortRule{tcp(53, 53, "4.0.0.0/8"), newInboundPortRule("udp", 53, 53, "5.0.0.0/8")}, []int{}},
		{"one rule from anywhere", []inboundPortRule{tcp(22, 22, "0.0.0.0/0"), tcp(443, 443, "10.0.0.0/8")}, []int{0}},
		{"ranges as wide as the internet", []inboundPortRule{tcp(22, 22, "0.0.0.0/1"), tcp(443, 443, "2000::/3")}, []int{0, 1}},
		{"a security group remote has no CIDR", []inboundPortRule{tcp(22, 22, "")}, []int{}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			assert.Equal(t, c.want, openInboundRuleIndexes(c.rules))
		})
	}
}

func TestNewInboundPortRule(t *testing.T) {
	// Synthetic: the protocol and port shapes a security group rule can carry.
	cases := []struct {
		name             string
		protocol         string
		portMin, portMax int64
		protocols        []string
		allPorts         bool
		from, to         int64
	}{
		{"tcp with null bounds is every port", "tcp", -1, -1, []string{"tcp"}, true, 0, 0},
		{"tcp 22-80", "tcp", 22, 80, []string{"tcp"}, false, 22, 80},
		{"tcp 1-65535 is every port", "tcp", 1, 65535, []string{"tcp"}, true, 0, 0},
		{"protocol is case-insensitive", "TCP", 443, 443, []string{"tcp"}, false, 443, 443},
		{"udp 53", "udp", 53, 53, []string{"udp"}, false, 53, 53},
		{"udp with one null bound is every port", "udp", 53, -1, []string{"udp"}, true, 0, 0},
		{"icmp ignores port bounds", "icmp", 8, 0, []string{"icmp"}, true, 0, 0},
		// The API sends no port bounds for icmp_tcp_udp, so it covers every
		// port of the protocols it names even if bounds were passed.
		{"icmp_tcp_udp with port bounds is every port", "icmp_tcp_udp", 22, 22, []string{"icmp", "tcp", "udp"}, true, 0, 0},
		{"all", "all", -1, -1, []string{protocolAll}, true, 0, 0},
		{"any", "any", -1, -1, []string{protocolAll}, true, 0, 0},
		{"empty protocol is every protocol", "", -1, -1, []string{protocolAll}, true, 0, 0},
		{"upper bound below lower is swapped", "tcp", 80, 22, []string{"tcp"}, false, 22, 80},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			r := newInboundPortRule(c.protocol, c.portMin, c.portMax, "203.0.113.0/24")
			assert.Equal(t, c.protocols, r.protocols)
			assert.Equal(t, c.allPorts, r.allPorts)
			if !c.allPorts {
				assert.Equal(t, c.from, r.from)
				assert.Equal(t, c.to, r.to)
			}
			assert.Equal(t, "203.0.113.0/24", r.source)
		})
	}
}

func TestPortBound(t *testing.T) {
	// Synthetic: the three states a decoded portMin or portMax can be in.
	set := plugin.TValue[int64]{Data: 22, State: plugin.StateIsSet}
	assert.Equal(t, int64(22), portBound(&set))
	null := plugin.TValue[int64]{State: plugin.StateIsSet | plugin.StateIsNull}
	assert.Equal(t, int64(-1), portBound(&null))
	failed := plugin.TValue[int64]{Data: 22, State: plugin.StateIsSet, Error: errors.New("unreadable")}
	assert.Equal(t, int64(-1), portBound(&failed))
}

func TestLoadBalancerListenerArgs(t *testing.T) {
	// Synthetic: an HTTPS listener with mutual TLS, an HTTP listener that
	// redirects to it, and a network listener on a port range, shaped after
	// the VPC API reference; no load balancer was available to measure.
	coll := unmarshal[vpcv1.LoadBalancerListenerCollection](t, `{"listeners": [
		{"id": "l-https", "protocol": "https", "port": 443, "port_min": 443, "port_max": 443,
		 "accept_proxy_protocol": false, "provisioning_status": "active", "created_at": "2026-10-01T08:00:00Z",
		 "href": "https://us-south.iaas.cloud.ibm.com/v1/load_balancers/lb-1/listeners/l-https",
		 "certificate_instance": {"crn": "crn:v1:bluemix:public:secrets-manager:us-south:a/acc:sm-guid:secret:cert-1"},
		 "client_authentication": {"certificate_authority": {"crn": "crn:v1:bluemix:public:secrets-manager:us-south:a/acc:sm-guid:secret:ca-1"}}},
		{"id": "l-http", "protocol": "http", "port": 80, "port_min": 80, "port_max": 80,
		 "accept_proxy_protocol": true, "provisioning_status": "active", "created_at": "2026-10-01T08:00:00Z",
		 "href": "https://us-south.iaas.cloud.ibm.com/v1/load_balancers/lb-1/listeners/l-http",
		 "https_redirect": {"http_status_code": 301, "listener": {"id": "l-https", "href": "https://us-south.iaas.cloud.ibm.com/v1/load_balancers/lb-1/listeners/l-https"}}},
		{"id": "l-range", "protocol": "tcp", "port": 1000, "port_min": 1000, "port_max": 2000,
		 "accept_proxy_protocol": false, "provisioning_status": "active", "created_at": "2026-10-01T08:00:00Z",
		 "href": "https://us-south.iaas.cloud.ibm.com/v1/load_balancers/lb-1/listeners/l-range"}
	]}`, vpcv1.UnmarshalLoadBalancerListenerCollection)
	require.Len(t, coll.Listeners, 3)

	https := loadBalancerListenerArgs("crn:lb-1", coll.Listeners[0])
	assert.Equal(t, "ibm.vpc.loadBalancer.listener/crn:lb-1/l-https", https["__id"].Value)
	assert.Equal(t, "https", https["protocol"].Value)
	assert.Equal(t, int64(443), https["port"].Value)
	assert.Equal(t, true, https["clientAuthentication"].Value)
	assert.Equal(t, false, https["httpsRedirect"].Value)
	assert.Equal(t, int64(0), https["httpsRedirectStatusCode"].Value)
	assert.Equal(t, false, https["acceptProxyProtocol"].Value)
	assert.NotNil(t, https["createdAt"].Value)
	cert, ca := listenerCertificateCRNs(coll.Listeners[0])
	assert.Equal(t, "crn:v1:bluemix:public:secrets-manager:us-south:a/acc:sm-guid:secret:cert-1", cert)
	assert.Equal(t, "crn:v1:bluemix:public:secrets-manager:us-south:a/acc:sm-guid:secret:ca-1", ca)

	http := loadBalancerListenerArgs("crn:lb-1", coll.Listeners[1])
	assert.Equal(t, true, http["httpsRedirect"].Value)
	assert.Equal(t, int64(301), http["httpsRedirectStatusCode"].Value)
	assert.Equal(t, false, http["clientAuthentication"].Value)
	assert.Equal(t, true, http["acceptProxyProtocol"].Value)
	cert, ca = listenerCertificateCRNs(coll.Listeners[1])
	assert.Equal(t, "", cert)
	assert.Equal(t, "", ca)

	rng := loadBalancerListenerArgs("crn:lb-1", coll.Listeners[2])
	assert.Equal(t, int64(1000), rng["portMin"].Value)
	assert.Equal(t, int64(2000), rng["portMax"].Value)
}

func TestSharesID(t *testing.T) {
	assert.True(t, sharesID([]string{"a", "b"}, []string{"c", "b"}))
	assert.False(t, sharesID([]string{"a"}, []string{"b"}))
	assert.False(t, sharesID([]string{""}, []string{""}), "an empty id never matches")
}
