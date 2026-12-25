// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"fmt"
	"strings"

	"github.com/aws/aws-sdk-go-v2/aws/arn"
	elasticache_types "github.com/aws/aws-sdk-go-v2/service/elasticache/types"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/types"
	"go.mondoo.com/mql/utils/netx"
)

// openIngressRulesFromSecurityGroups returns the ingress rules across the given
// security groups that open some port to the internet. The groups apply
// together, so their rules are judged together per protocol and port
// (openPermissions).
func openIngressRulesFromSecurityGroups(sgs *plugin.TValue[[]any]) ([]any, error) {
	if sgs == nil {
		return []any{}, nil
	}
	if sgs.Error != nil {
		return nil, sgs.Error
	}
	perms := []*mqlAwsEc2SecuritygroupIppermission{}
	for _, s := range sgs.Data {
		sg, ok := s.(*mqlAwsEc2Securitygroup)
		if !ok {
			continue
		}
		list := sg.GetIpPermissions()
		if list.Error != nil {
			return nil, list.Error
		}
		perms = append(perms, ippermissions(list.Data)...)
	}
	open, err := openPermissions(perms)
	if err != nil {
		return nil, err
	}
	rules := make([]any, 0, len(open))
	for _, perm := range open {
		rules = append(rules, perm)
	}
	return rules, nil
}

// ippermissions returns the security group rules of a list, skipping any
// other value.
func ippermissions(list []any) []*mqlAwsEc2SecuritygroupIppermission {
	res := make([]*mqlAwsEc2SecuritygroupIppermission, 0, len(list))
	for _, p := range list {
		if perm, ok := p.(*mqlAwsEc2SecuritygroupIppermission); ok {
			res = append(res, perm)
		}
	}
	return res
}

// permissionPortRules returns the portRule of each security group rule, with
// the rule's ranges and the entries of the prefix lists it references as its
// sources.
func permissionPortRules(perms []*mqlAwsEc2SecuritygroupIppermission) ([]portRule, error) {
	res := make([]portRule, 0, len(perms))
	for _, perm := range perms {
		ranges, err := securityGroupRuleRanges(perm)
		if err != nil {
			return nil, err
		}
		res = append(res, newPortRule(perm.IpProtocol.Data, perm.FromPort.Data, perm.ToPort.Data, ranges))
	}
	return res, nil
}

// openPermissions returns the security group rules that take part in opening
// some port to the internet: per protocol and port, the ranges of every rule
// covering that port, taken together, admit the internet (openRulesByPort).
// Rules from groups applied together must be passed together.
func openPermissions(perms []*mqlAwsEc2SecuritygroupIppermission) ([]*mqlAwsEc2SecuritygroupIppermission, error) {
	rules, err := permissionPortRules(perms)
	if err != nil {
		return nil, err
	}
	res := []*mqlAwsEc2SecuritygroupIppermission{}
	for _, i := range openRulesByPort(rules) {
		res = append(res, perms[i])
	}
	return res, nil
}

// securityGroupCount reports how many security groups are attached, and is used
// to tell "no security group opens this" apart from "security groups do not
// constrain this resource at all".
func securityGroupCount(sgs *plugin.TValue[[]any]) int {
	if sgs == nil {
		return 0
	}
	return len(sgs.Data)
}

// knownPublicAccess carries a public-access verdict a caller derived itself --
// from a load balancer scheme, a task network configuration, or the absence of
// any public endpoint at all -- rather than reading it off a resource field.
// The value is known, so it is never null.
func knownPublicAccess(publiclyAccessible bool) *plugin.TValue[bool] {
	return &plugin.TValue[bool]{Data: publiclyAccessible, State: plugin.StateIsSet}
}

// publicAccessIsUnknown reports whether a resource's public-access toggle was
// never read: the field does not exist for this resource shape (Aurora clusters
// do not carry PubliclyAccessible) or the call that would have answered it was
// denied.
func publicAccessIsUnknown(publiclyAccessible *plugin.TValue[bool]) bool {
	return publiclyAccessible == nil || publiclyAccessible.State&plugin.StateIsNull != 0
}

// buildNetworkExposure creates a shared aws.network.exposure from a resource's
// public-access toggle and its attached security groups.
//
// internetReachable requires the resource to be publicly accessible, and -- when
// security groups apply to it -- for one of them to open it. When no security
// group is attached, security groups are not what stands between the resource
// and the internet, so publiclyAccessible alone decides.
//
// That distinction matters most for load balancers: Network Load Balancers only
// support security groups when one was attached at creation (they cannot be
// added later) and Gateway Load Balancers never support them, so most NLBs
// report an empty list. Requiring sgAllows there made every internet-facing NLB
// -- including one with a world-open listener -- report internetReachable:false.
// It is also the safe direction when the group list could not be enumerated.
//
// A null public-access toggle stays null on the exposure, for both
// publiclyAccessible and internetReachable. Reading false out of a value nobody
// ever read would report the resource as shielded from the internet on evidence
// that does not exist, which silently passes an audit.
func buildNetworkExposure(runtime *plugin.Runtime, id string, publiclyAccessible *plugin.TValue[bool], sgs *plugin.TValue[[]any]) (*mqlAwsNetworkExposure, error) {
	return buildServiceExposure(runtime, id, publiclyAccessible, sgs, exposurePath{})
}

// servicePort is a protocol and port a resource accepts connections on.
type servicePort struct {
	// protocol is a security group protocol name ("tcp", "udp").
	protocol string
	port     int64
}

// tcpPorts returns the TCP service ports among ports, skipping the zero value
// a resource reports when it has no endpoint yet. It returns nil, ports
// unknown, when none is left.
func tcpPorts(ports ...int64) []servicePort {
	var res []servicePort
	for _, p := range ports {
		if p > 0 && p <= maxPort {
			res = append(res, servicePort{protocol: "tcp", port: p})
		}
	}
	return res
}

// exposurePath carries what decides a resource's reachability beyond its
// public toggle and security groups, where the resource exposes it.
type exposurePath struct {
	// ports are the ports the resource serves on. Nil means unknown: a
	// security group rule opening any port counts. An empty, non-nil list
	// means the resource serves on no port.
	ports []servicePort
	// subnets returns the subnets the resource's network interfaces are in,
	// and whether that list is complete (every subnet the resource names
	// could be resolved). Nil means the resource does not expose them, and
	// routes and network ACLs are not consulted.
	subnets func() (subnets []any, complete bool, err error)
}

// buildServiceExposure is buildNetworkExposure with the service ports and
// subnets of the resource.
//
// internetReachable requires the public toggle, then traffic to a service
// port from the internet: when security groups apply, the sources of every
// rule covering that protocol and port, taken together, must admit the
// internet; when none applies, every source is let through. With the subnets
// known, each such source is then paired with the subnet: it must route the
// source's address family to an internet gateway, and its network ACL must
// admit the traffic (ec2InternetReachable). A subnet route table or network
// ACL that could not be read leaves the verdict null rather than deciding it.
//
// securityGroupAllowsIngress and openIngressRules describe the security groups
// on any port, as before.
func buildServiceExposure(runtime *plugin.Runtime, id string, publiclyAccessible *plugin.TValue[bool], sgs *plugin.TValue[[]any], path exposurePath) (*mqlAwsNetworkExposure, error) {
	openRules, err := openIngressRulesFromSecurityGroups(sgs)
	if err != nil {
		return nil, err
	}

	publiclyAccessibleData := llx.NilData
	internetReachableData := llx.NilData
	if !publicAccessIsUnknown(publiclyAccessible) {
		publiclyAccessibleData = llx.BoolData(publiclyAccessible.Data)
		internetReachable := triFalse
		if publiclyAccessible.Data {
			internetReachable, err = serviceInternetReachable(sgs, path)
			if err != nil {
				return nil, err
			}
		}
		internetReachableData = internetReachable.rawData()
	}

	return newNetworkExposure(runtime, id, publiclyAccessibleData, internetReachableData, openRules)
}

// serviceInternetReachable decides whether internet traffic reaches a
// publicly accessible resource on one of its service ports.
func serviceInternetReachable(sgs *plugin.TValue[[]any], path exposurePath) (tribool, error) {
	sgsApply := securityGroupCount(sgs) > 0
	var rules []portRule
	if sgsApply {
		perms := []*mqlAwsEc2SecuritygroupIppermission{}
		for _, s := range sgs.Data {
			sg, ok := s.(*mqlAwsEc2Securitygroup)
			if !ok {
				continue
			}
			list := sg.GetIpPermissions()
			if list.Error != nil {
				return triFalse, list.Error
			}
			perms = append(perms, ippermissions(list.Data)...)
		}
		var err error
		rules, err = permissionPortRules(perms)
		if err != nil {
			return triFalse, err
		}
	}
	ingress := serviceIngressRules(sgsApply, rules, path.ports)

	if path.subnets == nil {
		return triFromBool(len(ingress) > 0), nil
	}
	if len(ingress) == 0 {
		return triFalse, nil
	}
	subnets, complete, err := path.subnets()
	if err != nil {
		return triFalse, err
	}
	candidates := []ingressCandidate{}
	for _, s := range subnets {
		subnet, ok := s.(*mqlAwsVpcSubnet)
		if !ok {
			continue
		}
		c, err := subnetIngressCandidate(subnet)
		if err != nil {
			return triFalse, err
		}
		c.rules = ingress
		candidates = append(candidates, c)
	}
	return serviceSubnetsReachable(candidates, complete), nil
}

// serviceSubnetsReachable is ec2InternetReachable over the subnets a resource
// may sit in: reachable through any of them. No subnet at all means the
// resource could not be placed, which is unknown, and so is a negative answer
// when a subnet the resource names could not be resolved: that one may be the
// subnet that routes the traffic in.
func serviceSubnetsReachable(candidates []ingressCandidate, complete bool) tribool {
	if len(candidates) == 0 {
		return triUnknown
	}
	verdict, _ := ec2InternetReachable(candidates)
	if !complete {
		verdict = verdict.or(triUnknown)
	}
	return verdict
}

// subnetIngressCandidate reads a subnet's routes and network ACL into an
// ingress candidate. The resource's addresses are not known per family, so it
// is taken to have both a public IPv4 and an IPv6 address: a publicly
// accessible endpoint has the former, and an IPv6 address in a subnet routing
// IPv6 to an internet gateway is reachable whatever the toggle says.
func subnetIngressCandidate(subnet *mqlAwsVpcSubnet) (ingressCandidate, error) {
	c := ingressCandidate{publicIpv4: true, hasIpv6: true}
	var err error
	c.routesIpv4, c.routesIpv6, err = subnetInternetIngress(subnet)
	if err != nil {
		return c, err
	}
	_, c.naclRules, c.naclRead, err = subnetNaclIngressRules(subnet)
	if err != nil {
		return c, err
	}
	return c, nil
}

// anywhereSources stand for every internet source when no security group
// filters the traffic.
var anywhereSources = []string{"0.0.0.0/0", "::/0"}

// serviceIngressRules returns the internet traffic that reaches a resource
// past its security groups, one entry per source: for each service port, the
// sources internetSources selects from the rules covering that protocol and
// port taken together. With the ports unknown, every rule's own range is used
// as openPortGroups judges them, so a rule opening any port counts. When no
// security group applies, every source reaches every service port (or every
// port, when they are unknown).
func serviceIngressRules(sgsApply bool, rules []portRule, ports []servicePort) []ingressRule {
	res := []ingressRule{}
	if ports == nil {
		if !sgsApply {
			for _, s := range anywhereSources {
				res = append(res, ingressRule{protocol: protocolAll, fromPort: -1, toPort: -1, source: s, ref: -1})
			}
			return res
		}
		for ri, sources := range pairedSources(rules) {
			r := rules[ri]
			from, to := r.from, r.to
			if r.allPorts {
				from, to = -1, -1
			}
			for _, s := range sources {
				res = append(res, ingressRule{protocol: r.protocol, fromPort: from, toPort: to, source: s, ref: ri})
			}
		}
		return res
	}
	for _, sp := range ports {
		sources := anywhereSources
		if sgsApply {
			sources = internetSources(portSources(rules, sp))
		}
		for _, s := range sources {
			res = append(res, ingressRule{protocol: normalizeProtocol(sp.protocol), fromPort: sp.port, toPort: sp.port, source: s, ref: -1})
		}
	}
	return res
}

// portSources returns the sources of every rule that covers a service port:
// a rule on all protocols, or on the port's protocol with the port in range.
// Protocol names and numbers compare equal ("tcp" and "6"). A rule whose
// protocol cannot be read as either counts as covering the port, so a value
// this code does not know never reads as closed.
func portSources(rules []portRule, sp servicePort) []string {
	proto := normalizeProtocol(sp.protocol)
	var res []string
	for _, r := range rules {
		if !isKnownProtocol(r.protocol) {
			res = append(res, r.sources...)
			continue
		}
		if r.protocol != protocolAll && r.protocol != proto {
			continue
		}
		if !r.allPorts && (sp.port < r.from || sp.port > r.to) {
			continue
		}
		res = append(res, r.sources...)
	}
	return res
}

// buildAllowListExposure creates an aws.network.exposure for an endpoint whose
// public side is gated by its own source allow-list rather than by security
// groups. internetReachable is the public toggle combined with whether that
// allow-list admits the whole internet. The security groups are still reported
// through securityGroupAllowsIngress and openIngressRules, but do not change the
// verdict. A null public-access toggle stays null, as in buildNetworkExposure.
func buildAllowListExposure(runtime *plugin.Runtime, id string, publiclyAccessible *plugin.TValue[bool], allowListOpen bool, sgs *plugin.TValue[[]any]) (*mqlAwsNetworkExposure, error) {
	openRules, err := openIngressRulesFromSecurityGroups(sgs)
	if err != nil {
		return nil, err
	}

	publiclyAccessibleData := llx.NilData
	internetReachableData := llx.NilData
	if !publicAccessIsUnknown(publiclyAccessible) {
		publiclyAccessibleData = llx.BoolData(publiclyAccessible.Data)
		internetReachableData = llx.BoolData(publiclyAccessible.Data && allowListOpen)
	}

	return newNetworkExposure(runtime, id, publiclyAccessibleData, internetReachableData, openRules)
}

func newNetworkExposure(runtime *plugin.Runtime, id string, publiclyAccessible, internetReachable *llx.RawData, openRules []any) (*mqlAwsNetworkExposure, error) {
	res, err := CreateResource(runtime, "aws.network.exposure", map[string]*llx.RawData{
		"__id":                       llx.StringData(id),
		"internetReachable":          internetReachable,
		"publiclyAccessible":         publiclyAccessible,
		"publicNetworkAccess":        publiclyAccessible,
		"securityGroupAllowsIngress": llx.BoolData(len(openRules) > 0),
		"openIngressRules":           llx.ArrayData(openRules, types.Resource("aws.ec2.securitygroup.ippermission")),
	})
	if err != nil {
		return nil, err
	}
	return res.(*mqlAwsNetworkExposure), nil
}

// cidrsAdmitInternet reports whether a source allow-list admits the internet:
// its entries, taken together, as netx judges them.
//
// An entry netx cannot read counts as open, so a value this function cannot
// read never reads as restricted, and a bare 0.0.0.0 or :: reads as every
// address. An empty list also counts as open: EKS applies 0.0.0.0/0 when no
// public access CIDRs are given, and describe-cluster returns that value rather
// than an empty list.
func cidrsAdmitInternet(cidrs []any) bool {
	if len(cidrs) == 0 {
		return true
	}
	entries := make([]string, 0, len(cidrs))
	for _, c := range cidrs {
		s, ok := c.(string)
		if !ok {
			return true
		}
		entries = append(entries, s)
	}
	set, unparsed := netx.ParseAddressSet(entries, netx.ParseOptions{UnspecifiedIsAny: true})
	return len(unparsed) > 0 || set.AdmitsInternet()
}

// portsOf reads a resource's service port field. A port that could not be
// read leaves the ports unknown.
func portsOf(port *plugin.TValue[int64]) []servicePort {
	if port == nil || port.Error != nil || port.State&plugin.StateIsNull != 0 {
		return nil
	}
	return tcpPorts(port.Data)
}

// subnetsOf wraps a resource's subnet accessor for an exposurePath. named
// returns how many subnets the resource names, read after the accessor ran;
// the list is complete only when every one of them resolved, since some
// accessors skip a subnet they cannot resolve.
func subnetsOf(get func() *plugin.TValue[[]any], named func() int) func() ([]any, bool, error) {
	return func() ([]any, bool, error) {
		subnets := get()
		if subnets.Error != nil {
			return nil, false, subnets.Error
		}
		return subnets.Data, subnetListComplete(len(subnets.Data), named()), nil
	}
}

// rdsNamedSubnets is how many subnets the instance's DB subnet group names.
func rdsNamedSubnets(a *mqlAwsRdsDbinstance) int {
	if a.cacheSubnets == nil {
		return 0
	}
	return len(a.cacheSubnets.Subnets)
}

// subnetListComplete reports whether every subnet a resource names resolved.
func subnetListComplete(resolved, named int) bool {
	return resolved >= named
}

func (a *mqlAwsRdsDbinstance) exposure() (*mqlAwsNetworkExposure, error) {
	arn := a.GetArn()
	if arn.Error != nil {
		return nil, arn.Error
	}
	publiclyAccessible := a.GetPubliclyAccessible()
	if publiclyAccessible.Error != nil {
		return nil, publiclyAccessible.Error
	}
	return buildServiceExposure(a.MqlRuntime, arn.Data+"/exposure", publiclyAccessible, a.GetSecurityGroups(),
		exposurePath{ports: portsOf(a.GetPort()), subnets: subnetsOf(a.GetSubnets, func() int { return rdsNamedSubnets(a) })})
}

func (a *mqlAwsDocumentdbInstance) exposure() (*mqlAwsNetworkExposure, error) {
	arn := a.GetArn()
	if arn.Error != nil {
		return nil, arn.Error
	}
	publiclyAccessible := a.GetPubliclyAccessible()
	if publiclyAccessible.Error != nil {
		return nil, publiclyAccessible.Error
	}
	return buildServiceExposure(a.MqlRuntime, arn.Data+"/exposure", publiclyAccessible, a.GetSecurityGroups(),
		exposurePath{ports: portsOf(a.GetEndpointPort())})
}

// listenerServicePorts reads the ports of a load balancer's listeners from
// listenerDescriptions: "Port" and "Protocol" at the top level on an
// application or network load balancer, under "Listener" as
// "LoadBalancerPort" and "Protocol" on a classic one. TCP, HTTP, HTTPS, TLS
// and SSL listeners serve TCP, UDP and QUIC listeners UDP, and TCP_UDP and
// TCP_QUIC listeners both. It returns nil, ports unknown, when a listener's
// port cannot be read or its protocol is not one of these, and an empty list
// when there is no listener, so nothing is served.
func listenerServicePorts(descriptions []any) []servicePort {
	res := []servicePort{}
	for _, d := range descriptions {
		desc, ok := d.(map[string]any)
		if !ok {
			return nil
		}
		port, protocol := desc["Port"], desc["Protocol"]
		if l, ok := desc["Listener"].(map[string]any); ok {
			port, protocol = l["LoadBalancerPort"], l["Protocol"]
		}
		p, ok := port.(float64)
		if !ok || p <= 0 || p > maxPort {
			return nil
		}
		proto, _ := protocol.(string)
		tcp := servicePort{protocol: "tcp", port: int64(p)}
		udp := servicePort{protocol: "udp", port: int64(p)}
		switch strings.ToUpper(proto) {
		case "TCP", "HTTP", "HTTPS", "TLS", "SSL":
			res = append(res, tcp)
		case "UDP", "QUIC":
			res = append(res, udp)
		case "TCP_UDP", "TCP_QUIC":
			res = append(res, tcp, udp)
		default:
			// A protocol this code does not know: judge any port.
			return nil
		}
	}
	return res
}

func (a *mqlAwsElbLoadbalancer) exposure() (*mqlAwsNetworkExposure, error) {
	arn := a.GetArn()
	if arn.Error != nil {
		return nil, arn.Error
	}
	scheme := a.GetScheme()
	if scheme.Error != nil {
		return nil, scheme.Error
	}
	var ports []servicePort
	if descriptions := a.GetListenerDescriptions(); descriptions.Error == nil {
		ports = listenerServicePorts(descriptions.Data)
	}
	subnets := func() ([]any, bool, error) {
		list := a.GetSubnets()
		if list.Error != nil {
			return nil, false, list.Error
		}
		// subnets() skips a subnet it cannot resolve.
		return list.Data, subnetListComplete(len(list.Data), len(a.cacheSubnetIds)), nil
	}
	return buildServiceExposure(a.MqlRuntime, arn.Data+"/exposure", knownPublicAccess(scheme.Data == "internet-facing"),
		a.GetSecurityGroups(), exposurePath{ports: ports, subnets: subnets})
}

func (a *mqlAwsRdsDbcluster) exposure() (*mqlAwsNetworkExposure, error) {
	arn := a.GetArn()
	if arn.Error != nil {
		return nil, arn.Error
	}
	publiclyAccessible := a.GetPubliclyAccessible()
	if publiclyAccessible.Error != nil {
		return nil, publiclyAccessible.Error
	}
	return buildServiceExposure(a.MqlRuntime, arn.Data+"/exposure", publiclyAccessible, a.GetSecurityGroups(),
		exposurePath{ports: portsOf(a.GetPort())})
}

func (a *mqlAwsRedshiftCluster) exposure() (*mqlAwsNetworkExposure, error) {
	arn := a.GetArn()
	if arn.Error != nil {
		return nil, arn.Error
	}
	publiclyAccessible := a.GetPubliclyAccessible()
	if publiclyAccessible.Error != nil {
		return nil, publiclyAccessible.Error
	}
	return buildServiceExposure(a.MqlRuntime, arn.Data+"/exposure", publiclyAccessible, a.GetSecurityGroups(),
		exposurePath{ports: portsOf(a.GetEndpointPort())})
}

func (a *mqlAwsMqBroker) exposure() (*mqlAwsNetworkExposure, error) {
	arn := a.GetArn()
	if arn.Error != nil {
		return nil, arn.Error
	}
	publiclyAccessible := a.GetPubliclyAccessible()
	if publiclyAccessible.Error != nil {
		return nil, publiclyAccessible.Error
	}
	return buildServiceExposure(a.MqlRuntime, arn.Data+"/exposure", publiclyAccessible, a.GetSecurityGroups(),
		exposurePath{subnets: subnetsOf(a.GetSubnets, func() int { return len(a.cacheSubnetIds) })})
}

func (a *mqlAwsDmsReplicationInstance) exposure() (*mqlAwsNetworkExposure, error) {
	arn := a.GetArn()
	if arn.Error != nil {
		return nil, arn.Error
	}
	publiclyAccessible := a.GetPubliclyAccessible()
	if publiclyAccessible.Error != nil {
		return nil, publiclyAccessible.Error
	}
	var path exposurePath
	group := a.GetSubnetGroup()
	if group.Error != nil {
		return nil, group.Error
	}
	if group.Data != nil {
		path.subnets = subnetsOf(group.Data.GetSubnets, func() int { return len(group.Data.cacheSubnetIds) })
	}
	return buildServiceExposure(a.MqlRuntime, arn.Data+"/exposure", publiclyAccessible, a.GetSecurityGroups(), path)
}

// mskPublicPorts are the ports MSK brokers serve on through public access:
// TLS, SASL/SCRAM and IAM.
var mskPublicPorts = tcpPorts(9194, 9196, 9198)

func (a *mqlAwsMskCluster) exposure() (*mqlAwsNetworkExposure, error) {
	arn := a.GetArn()
	if arn.Error != nil {
		return nil, arn.Error
	}
	publicAccess := a.GetPublicAccess()
	if publicAccess.Error != nil {
		return nil, publicAccess.Error
	}
	return buildServiceExposure(a.MqlRuntime, arn.Data+"/exposure", publicAccess, a.GetSecurityGroups(),
		exposurePath{ports: mskPublicPorts, subnets: subnetsOf(a.GetSubnets, func() int { return len(a.cacheSubnetIds) })})
}

// buildVpcOnlyExposure builds a network exposure for a service that has no
// public endpoint (it is only reachable inside its VPC). publiclyAccessible and
// internetReachable are therefore always false; the value is in surfacing any
// attached security group that opens the resource to a public source.
func buildVpcOnlyExposure(a interface {
	GetArn() *plugin.TValue[string]
	GetSecurityGroups() *plugin.TValue[[]any]
}, runtime *plugin.Runtime) (*mqlAwsNetworkExposure, error) {
	arn := a.GetArn()
	if arn.Error != nil {
		return nil, arn.Error
	}
	return buildNetworkExposure(runtime, arn.Data+"/exposure", knownPublicAccess(false), a.GetSecurityGroups())
}

func (a *mqlAwsDocumentdbCluster) exposure() (*mqlAwsNetworkExposure, error) {
	return buildVpcOnlyExposure(a, a.MqlRuntime)
}

// exposure reports the internet exposure of the cluster's Kubernetes API server
// endpoint. The public endpoint is gated by publicAccessCidrs alone; security
// groups apply only to the private endpoint, so they are reported but do not
// decide internetReachable.
func (a *mqlAwsEksCluster) exposure() (*mqlAwsNetworkExposure, error) {
	arn := a.GetArn()
	if arn.Error != nil {
		return nil, arn.Error
	}
	publicAccess := a.GetEndpointPublicAccess()
	if publicAccess.Error != nil {
		return nil, publicAccess.Error
	}
	cidrs := a.GetPublicAccessCidrs()
	if cidrs.Error != nil {
		return nil, cidrs.Error
	}
	return buildAllowListExposure(a.MqlRuntime, arn.Data+"/exposure", publicAccess,
		cidrsAdmitInternet(cidrs.Data), a.GetClusterSecurityGroups())
}

// exposure reports the internet exposure of tasks the service runs.
//
// Only awsvpc networking carries a public-IP assignment and task-level security
// groups. A service using host or bridge networking has neither, and its
// reachability is decided by the container instance, so exposure is null rather
// than a verdict about the wrong thing.
func (a *mqlAwsEcsService) exposure() (*mqlAwsNetworkExposure, error) {
	arn := a.GetArn()
	if arn.Error != nil {
		return nil, arn.Error
	}

	netConfig := a.GetNetworkConfiguration()
	if netConfig.Error != nil {
		return nil, netConfig.Error
	}
	if netConfig.Data == nil {
		a.Exposure.State = plugin.StateIsNull | plugin.StateIsSet
		return nil, nil
	}
	vpcConfig := netConfig.Data.GetAwsVpcConfiguration()
	if vpcConfig.Error != nil {
		return nil, vpcConfig.Error
	}
	if vpcConfig.Data == nil {
		a.Exposure.State = plugin.StateIsNull | plugin.StateIsSet
		return nil, nil
	}

	assignPublicIp := vpcConfig.Data.GetAssignPublicIp()
	if assignPublicIp.Error != nil {
		return nil, assignPublicIp.Error
	}
	sgIds := vpcConfig.Data.GetSecurityGroups()
	if sgIds.Error != nil {
		return nil, sgIds.Error
	}

	subnetIds := vpcConfig.Data.GetSubnets()
	if subnetIds.Error != nil {
		return nil, subnetIds.Error
	}

	sgs, err := resolveSecurityGroupsByIdInArnScope(a.MqlRuntime, arn.Data, sgIds.Data)
	if err != nil {
		return nil, err
	}
	// A public IP only matters in a subnet that routes to an internet
	// gateway, so the task subnets decide it.
	path := exposurePath{subnets: func() ([]any, bool, error) {
		// resolveSubnetsByIdInArnScope returns an error rather than skipping
		// a subnet it cannot resolve, so whenever it returns the list is
		// complete, unlike the subnetsOf callers, which can drop entries.
		subnets, err := resolveSubnetsByIdInArnScope(a.MqlRuntime, arn.Data, subnetIds.Data)
		return subnets, true, err
	}}
	return buildServiceExposure(a.MqlRuntime, arn.Data+"/exposure",
		knownPublicAccess(strings.EqualFold(assignPublicIp.Data, "ENABLED")),
		&plugin.TValue[[]any]{Data: sgs, State: plugin.StateIsSet}, path)
}

// resolveSubnetsByIdInArnScope turns bare subnet IDs into subnet resources,
// taking the region and account from a sibling ARN.
func resolveSubnetsByIdInArnScope(runtime *plugin.Runtime, scopeArn string, subnetIds []any) ([]any, error) {
	parsed, err := arn.Parse(scopeArn)
	if err != nil {
		return nil, err
	}
	res := []any{}
	for _, raw := range subnetIds {
		id, ok := raw.(string)
		if !ok || id == "" {
			continue
		}
		subnet, err := NewResource(runtime, ResourceAwsVpcSubnet, map[string]*llx.RawData{
			"arn": llx.StringData(fmt.Sprintf(subnetArnPattern, parsed.Region, parsed.AccountID, id)),
		})
		if err != nil {
			return nil, err
		}
		res = append(res, subnet)
	}
	return res, nil
}

// resolveSecurityGroupsByIdInArnScope turns bare security group IDs into typed
// resources, taking the region and account from a sibling ARN. Services that
// store group IDs rather than ARNs have no other way to name the scope.
func resolveSecurityGroupsByIdInArnScope(runtime *plugin.Runtime, scopeArn string, sgIds []any) ([]any, error) {
	parsed, err := arn.Parse(scopeArn)
	if err != nil {
		return nil, err
	}
	handler := securityGroupIdHandler{}
	arns := make([]string, 0, len(sgIds))
	for _, raw := range sgIds {
		sgId, ok := raw.(string)
		if !ok || sgId == "" {
			continue
		}
		arns = append(arns, fmt.Sprintf(securityGroupArnPattern, parsed.Region, parsed.AccountID, sgId))
	}
	handler.setSecurityGroupArns(arns)
	return handler.newSecurityGroupResources(runtime)
}

// exposure reports the internet exposure of the App Runner service endpoint.
// App Runner does not gate inbound traffic with security groups, so the
// public-accessibility setting alone decides.
func (a *mqlAwsApprunnerService) exposure() (*mqlAwsNetworkExposure, error) {
	arn := a.GetArn()
	if arn.Error != nil {
		return nil, arn.Error
	}
	publiclyAccessible := a.GetIsPubliclyAccessible()
	if publiclyAccessible.Error != nil {
		return nil, publiclyAccessible.Error
	}
	return buildNetworkExposure(a.MqlRuntime, arn.Data+"/exposure", publiclyAccessible, nil)
}

// exposure reports the internet exposure of the notebook instance. The
// security groups live on the details sub-resource, which is a separate API
// call, so this is the one exposure accessor that can cost a fetch.
//
// directInternetAccess is an outbound setting (the notebook reaching the
// internet through a SageMaker-managed network), not a statement about inbound
// reachability. With it enabled, the notebook sits on SageMaker's network and
// the API says nothing about what can reach it, so publiclyAccessible and
// internetReachable are null. With it disabled, the notebook's interface is
// in the customer's subnet, and that subnet's route to an internet gateway,
// its network ACL and the notebook's security groups (on any port) decide
// internetReachable, null when one of them could not be read.
func (a *mqlAwsSagemakerNotebookinstance) exposure() (*mqlAwsNetworkExposure, error) {
	arn := a.GetArn()
	if arn.Error != nil {
		return nil, arn.Error
	}
	details := a.GetDetails()
	if details.Error != nil {
		return nil, details.Error
	}
	if details.Data == nil {
		a.Exposure.State = plugin.StateIsNull | plugin.StateIsSet
		return nil, nil
	}
	sgs := details.Data.GetSecurityGroups()
	openRules, err := openIngressRulesFromSecurityGroups(sgs)
	if err != nil {
		return nil, err
	}
	id := arn.Data + "/exposure"

	direct := details.Data.GetDirectInternetAccess()
	if direct.Error != nil {
		return nil, direct.Error
	}
	if direct.IsNull() || direct.Data {
		return newNetworkExposure(a.MqlRuntime, id, llx.NilData, llx.NilData, openRules)
	}

	subnet := func() ([]any, bool, error) {
		s := details.Data.GetSubnet()
		if s.Error != nil {
			return nil, false, s.Error
		}
		if s.Data == nil {
			return []any{}, false, nil
		}
		return []any{s.Data}, true, nil
	}
	reachable, err := serviceInternetReachable(sgs, exposurePath{subnets: subnet})
	if err != nil {
		return nil, err
	}
	// A notebook has no public-access toggle to report.
	return newNetworkExposure(a.MqlRuntime, id, llx.NilData, reachable.rawData(), openRules)
}

func (a *mqlAwsElasticacheCluster) exposure() (*mqlAwsNetworkExposure, error) {
	return buildVpcOnlyExposure(a, a.MqlRuntime)
}

// serverlessCacheExposureInputs decides the public-access toggle for a
// serverless cache from its connectionType, and whether its security groups
// stand between the cache and the internet.
//
// A public cache is reached over the internet directly; its security groups
// only authorize traffic to the VPC endpoint, so they are not consulted. A vpc
// cache, and one that reports no connection type (ElastiCache's default is
// vpc), is reachable only through its VPC endpoint. A value this SDK does not
// know leaves public access unknown rather than guessing.
func serverlessCacheExposureInputs(connectionType string) (publicAccess *plugin.TValue[bool], securityGroupsApply bool) {
	switch elasticache_types.ConnectionType(connectionType) {
	case elasticache_types.ConnectionTypePublic:
		return knownPublicAccess(true), false
	case elasticache_types.ConnectionTypeVpc, "":
		return knownPublicAccess(false), true
	default:
		return &plugin.TValue[bool]{State: plugin.StateIsSet | plugin.StateIsNull}, true
	}
}

func (a *mqlAwsElasticacheServerlessCache) exposure() (*mqlAwsNetworkExposure, error) {
	arn := a.GetArn()
	if arn.Error != nil {
		return nil, arn.Error
	}
	connectionType := a.GetConnectionType()
	if connectionType.Error != nil {
		return nil, connectionType.Error
	}
	publicAccess, securityGroupsApply := serverlessCacheExposureInputs(connectionType.Data)
	var sgs *plugin.TValue[[]any]
	if securityGroupsApply {
		sgs = a.GetSecurityGroups()
	}
	return buildNetworkExposure(a.MqlRuntime, arn.Data+"/exposure", publicAccess, sgs)
}

func (a *mqlAwsMemorydbCluster) exposure() (*mqlAwsNetworkExposure, error) {
	return buildVpcOnlyExposure(a, a.MqlRuntime)
}

// exposure takes the public toggle of a Neptune cluster from its instances:
// the cluster has none of its own, and its endpoints resolve to them.
func (a *mqlAwsNeptuneCluster) exposure() (*mqlAwsNetworkExposure, error) {
	arn := a.GetArn()
	if arn.Error != nil {
		return nil, arn.Error
	}
	members := a.GetMembers()
	if members.Error != nil {
		return nil, members.Error
	}
	publicAccess := neptuneMembersPublicAccess(members.Data, len(a.cacheMemberIdentifiers))
	return buildNetworkExposure(a.MqlRuntime, arn.Data+"/exposure", publicAccess, a.GetSecurityGroups())
}

// neptuneMembersPublicAccess reports whether any of a cluster's instances is
// publicly accessible. memberCount is how many instances the cluster says it
// has: when none of the instances found is public and one of them was not found
// or does not say, the answer is null.
func neptuneMembersPublicAccess(members []any, memberCount int) *plugin.TValue[bool] {
	unknown := len(members) < memberCount
	for _, m := range members {
		inst, ok := m.(*mqlAwsNeptuneInstance)
		if !ok {
			unknown = true
			continue
		}
		public := inst.GetPubliclyAccessible()
		switch {
		case public.Error != nil || publicAccessIsUnknown(public):
			unknown = true
		case public.Data:
			return knownPublicAccess(true)
		}
	}
	if unknown {
		return &plugin.TValue[bool]{State: plugin.StateIsSet | plugin.StateIsNull}
	}
	return knownPublicAccess(false)
}
