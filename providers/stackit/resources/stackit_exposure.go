// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"errors"
	"math"
	"slices"
	"strconv"
	"strings"

	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/types"
	"go.mondoo.com/mql/utils/netx"
)

// errFlexReachabilityUnknown is returned by a Flex instance's
// internetReachable() when the instance detail (and thus its ACL) could not be
// fetched, typically because the token can list instances but is denied
// GetInstance. Surfacing an error keeps an `internetReachable == false`
// assertion from passing vacuously when exposure was never actually determined.
var errFlexReachabilityUnknown = errors.New("stackit: cannot determine internet reachability, instance ACL unavailable (access denied to GetInstance)")

// nicsHavePublicIp reports whether any network interface dict carries a
// non-empty public IP.
func nicsHavePublicIp(nics []any) bool {
	for _, n := range nics {
		nic, ok := n.(map[string]any)
		if !ok {
			continue
		}
		if ip, ok := nic["publicIp"].(string); ok && ip != "" {
			return true
		}
	}
	return false
}

// protocolAny is the normalized protocol of a rule that matches every
// protocol.
const protocolAny = "any"

// normalizeRuleProtocol folds a rule protocol's names and numbers onto one
// spelling. An empty value, "any", "all" or "-1" matches every protocol.
func normalizeRuleProtocol(protocol string) string {
	switch p := strings.ToLower(strings.TrimSpace(protocol)); p {
	case "", "any", "all", "-1":
		return protocolAny
	case "6":
		return "tcp"
	case "17":
		return "udp"
	case "1":
		return "icmp"
	default:
		return p
	}
}

// ingressPortRule is one ingress rule as openIngressPortGroups reads it.
type ingressPortRule struct {
	// protocol is normalized (normalizeRuleProtocol).
	protocol string
	// allPorts is true for a rule on every port of its protocol, or on a
	// protocol without ports; from and to are ignored then.
	allPorts bool
	from, to int64
	source   string
}

// newIngressPortRule builds an ingressPortRule from a rule's protocol, port
// range and remote range. Only TCP and UDP carry ports; a range of 0-0 (not
// set) is every port. A range whose upper bound is unset or below the lower
// one is the lower port alone.
func newIngressPortRule(protocol string, portMin, portMax int64, source string) ingressPortRule {
	r := ingressPortRule{protocol: normalizeRuleProtocol(protocol), source: source, allPorts: true}
	if (r.protocol == "tcp" || r.protocol == "udp") && (portMin > 0 || portMax > 0) {
		if portMax < portMin {
			portMax = portMin
		}
		if portMin > 1 || portMax < 65535 {
			r.allPorts = false
			r.from, r.to = portMin, portMax
		}
	}
	return r
}

// openIngressPortGroups returns, for every protocol and port that some rules
// open to the internet together, the indexes of the rules covering it. Rules
// are judged together per port, not one at a time: two rules on the same port,
// each for one half of a /7, admit the internet between them.
//
// For each protocol, the candidate ports are the first port of every rule's
// range: the rules covering any port are the same as or a subset of those
// covering the nearest candidate at or below it. -1 stands for a port only
// all-ports rules cover. A port is open when the sources of every rule
// covering it, taken together, admit the internet as netx judges them.
func openIngressPortGroups(rules []ingressPortRule) [][]int {
	protocols := []string{protocolAny}
	for _, r := range rules {
		if !slices.Contains(protocols, r.protocol) {
			protocols = append(protocols, r.protocol)
		}
	}
	var groups [][]int
	for _, proto := range protocols {
		var candidates []int
		for i, r := range rules {
			if r.protocol == protocolAny || r.protocol == proto {
				candidates = append(candidates, i)
			}
		}
		ports := []int64{-1}
		for _, i := range candidates {
			if !rules[i].allPorts {
				ports = append(ports, rules[i].from)
			}
		}
		for _, port := range ports {
			var members []int
			var sources []string
			for _, i := range candidates {
				r := rules[i]
				if r.allPorts || (port >= r.from && port <= r.to) {
					members = append(members, i)
					sources = append(sources, r.source)
				}
			}
			if len(members) == 0 || !netx.CoversInternet(sources...) {
				continue
			}
			if !slices.ContainsFunc(groups, func(g []int) bool { return slices.Equal(g, members) }) {
				groups = append(groups, members)
			}
		}
	}
	return groups
}

// openIngressRuleIndexes returns the indexes of the rules that take part in
// some port's opening (openIngressPortGroups), in ascending order.
func openIngressRuleIndexes(rules []ingressPortRule) []int {
	res := []int{}
	for _, g := range openIngressPortGroups(rules) {
		for _, i := range g {
			if !slices.Contains(res, i) {
				res = append(res, i)
			}
		}
	}
	slices.Sort(res)
	return res
}

// securityRuleOpenness is securityRuleOpenToInternet with the rule's remote
// security group taken into account. An ingress rule naming neither an IP
// range nor a remote security group has no remote the API defines: the SDK
// documents ipRange only as "the remote IP range which the rule should match",
// and the console asks for an explicit "Any Source" (0.0.0.0/0) to match
// every source
// (https://docs.stackit.cloud/products/network/core-networking/security-groups/how-tos/create-and-manage-security-groups-and-rules/).
// known is false for that rule.
func securityRuleOpenness(direction, ipRange, remoteSecurityGroupId string) (open, known bool) {
	if !strings.EqualFold(direction, "ingress") {
		return false, true
	}
	if strings.TrimSpace(ipRange) == "" {
		return false, strings.TrimSpace(remoteSecurityGroupId) != ""
	}
	return netx.CoversInternet(ipRange), true
}

func (r *mqlStackitSecurityGroupRule) openToInternet() (bool, error) {
	open, known := securityRuleOpenness(r.Direction.Data, r.IpRange.Data, r.RemoteSecurityGroupId.Data)
	if !known {
		r.OpenToInternet.State = plugin.StateIsSet | plugin.StateIsNull
		return false, nil
	}
	return open, nil
}

// skeControlPlaneInternetReachable reports whether an SKE kube-apiserver
// accepts connections from the internet. "By default, your Kubernetes control
// plane is exposed to the public internet. This is equivalent to setting
// accessScope: "PUBLIC". If you set accessScope: "SNA" instead, your
// Kubernetes control plane will only be exposed within the SNA"
// (https://docs.stackit.cloud/products/runtime/kubernetes-engine/basics/networking/),
// so an empty scope is public. A public control plane is then open unless the
// ACL extension is enabled, and with it only "requests that origin from an IP
// within one of the specified ranges are allowed"
// (https://docs.stackit.cloud/products/runtime/kubernetes-engine/how-tos/configure-access-control-for-your-cluster/),
// judged together; an enabled ACL with no CIDRs admits no client. known is
// false for a scope this provider does not know.
func skeControlPlaneInternetReachable(accessScope string, aclEnabled bool, allowedCidrs []string) (reachable, known bool) {
	switch strings.ToUpper(strings.TrimSpace(accessScope)) {
	case "SNA":
		return false, true
	case "", "PUBLIC":
	default:
		return false, false
	}
	if !aclEnabled {
		return true, true
	}
	return netx.CoversInternet(allowedCidrs...), true
}

func (c *mqlStackitSkeCluster) internetReachable() (bool, error) {
	cidrs := make([]string, 0, len(c.ApiServerAclAllowedCidrs.Data))
	for _, v := range c.ApiServerAclAllowedCidrs.Data {
		if s, ok := v.(string); ok {
			cidrs = append(cidrs, s)
		}
	}
	reachable, known := skeControlPlaneInternetReachable(c.ControlPlaneAccessScope.Data, c.ApiServerAclEnabled.Data, cidrs)
	if !known {
		c.InternetReachable.State = plugin.StateIsSet | plugin.StateIsNull
		return false, nil
	}
	return reachable, nil
}

// exposure breaks down whether the server is reachable from the internet: a
// network interface with a public IP combined with security group ingress
// rules that, judged together per protocol and port, admit the internet.
func (s *mqlStackitServer) exposure() (*mqlStackitNetworkExposure, error) {
	id := s.GetId()
	if id.Error != nil {
		return nil, id.Error
	}

	hasPublicIp := nicsHavePublicIp(s.cacheNics)

	// The groups attached to the server apply together, so their ingress rules
	// are judged together.
	var ingress []*mqlStackitSecurityGroupRule
	var portRules []ingressPortRule
	sgs := s.GetSecurityGroups()
	if sgs.Error != nil {
		return nil, sgs.Error
	}
	for _, g := range sgs.Data {
		sg, ok := g.(*mqlStackitSecurityGroup)
		if !ok {
			continue
		}
		rules := sg.GetRules()
		if rules.Error != nil {
			return nil, rules.Error
		}
		for _, r := range rules.Data {
			rule, ok := r.(*mqlStackitSecurityGroupRule)
			if !ok {
				continue
			}
			direction := rule.GetDirection()
			if direction.Error != nil {
				return nil, direction.Error
			}
			if !strings.EqualFold(direction.Data, "ingress") {
				continue
			}
			ipRange := rule.GetIpRange()
			if ipRange.Error != nil {
				return nil, ipRange.Error
			}
			protocol := rule.GetProtocol()
			if protocol.Error != nil {
				return nil, protocol.Error
			}
			portMin := rule.GetPortRangeMin()
			if portMin.Error != nil {
				return nil, portMin.Error
			}
			portMax := rule.GetPortRangeMax()
			if portMax.Error != nil {
				return nil, portMax.Error
			}
			ingress = append(ingress, rule)
			portRules = append(portRules, newIngressPortRule(protocol.Data, portMin.Data, portMax.Data, ipRange.Data))
		}
	}
	openRules := []any{}
	for _, i := range openIngressRuleIndexes(portRules) {
		openRules = append(openRules, ingress[i])
	}
	sgAllows := len(openRules) > 0
	internetReachable := hasPublicIp && sgAllows

	res, err := CreateResource(s.MqlRuntime, "stackit.network.exposure", map[string]*llx.RawData{
		"__id":                       llx.StringData("stackit.server/" + id.Data + "/exposure"),
		"internetReachable":          llx.BoolData(internetReachable),
		"hasPublicIp":                llx.BoolData(hasPublicIp),
		"securityGroupAllowsIngress": llx.BoolData(sgAllows),
		"openIngressRules":           llx.ArrayData(openRules, types.Resource("stackit.securityGroup.rule")),
	})
	if err != nil {
		return nil, err
	}
	return res.(*mqlStackitNetworkExposure), nil
}

// aclAllowsAnyAddress reports whether a list of allowed source CIDRs leaves the
// resource open to the internet. An empty (or all-blank) allow-list means "no
// restriction" — every address is admitted. Otherwise the entries are judged
// together, so 0.0.0.0/1 plus 128.0.0.0/1 is as open as 0.0.0.0/0 (see
// netx.AdmitsInternet).
func aclAllowsAnyAddress(ranges []string) bool {
	hasEntry := false
	for _, r := range ranges {
		if strings.TrimSpace(r) != "" {
			hasEntry = true
			break
		}
	}
	return !hasEntry || netx.CoversInternet(ranges...)
}

// dictStrSlice coerces a dict value that should be a list of strings into a
// []string. It accepts a JSON array of strings ([]any) as well as a single
// comma-separated string (the form some DBaaS parameter blobs use for ACLs).
func dictStrSlice(v any) []string {
	switch t := v.(type) {
	case []any:
		out := make([]string, 0, len(t))
		for _, e := range t {
			if s, ok := e.(string); ok {
				out = append(out, s)
			}
		}
		return out
	case []string:
		return t
	case string:
		if strings.TrimSpace(t) == "" {
			return nil
		}
		parts := strings.Split(t, ",")
		out := make([]string, 0, len(parts))
		for _, p := range parts {
			out = append(out, strings.TrimSpace(p))
		}
		return out
	default:
		return nil
	}
}

// dictStr reads a single string value out of a dict, returning "" when the
// value is missing or not a string.
func dictStr(v any) string {
	if s, ok := v.(string); ok {
		return s
	}
	return ""
}

// dictInt reads a whole number out of a dict value. Values that arrived
// through a JSON round-trip are float64; native ints and numeric strings are
// accepted too. The second result is false when the value is absent, not
// numeric, or not a whole number.
func dictInt(v any) (int64, bool) {
	switch n := v.(type) {
	case nil:
		return 0, false
	case int64:
		return n, true
	case int:
		return int64(n), true
	case int32:
		return int64(n), true
	case float64:
		if n < math.MinInt64 || n > math.MaxInt64 || n != float64(int64(n)) {
			return 0, false
		}
		return int64(n), true
	case string:
		i, err := strconv.ParseInt(strings.TrimSpace(n), 10, 64)
		if err != nil {
			return 0, false
		}
		return i, true
	}
	return 0, false
}

// dictBool reads a bool-ish value out of a dict. STACKIT parameter blobs encode
// booleans as actual bools or as the strings "true"/"false".
func dictBool(v any) bool {
	switch t := v.(type) {
	case bool:
		return t
	case string:
		return strings.EqualFold(strings.TrimSpace(t), "true")
	default:
		return false
	}
}

// lbAccessControlRanges pulls the allowed-source-range allow-list out of a load
// balancer's `options` dict (options.accessControl.allowedSourceRanges). Both
// the legacy and ALB load balancers serialize options with the same shape.
func lbAccessControlRanges(options any) []string {
	opts, ok := options.(map[string]any)
	if !ok {
		return nil
	}
	ac, ok := opts["accessControl"].(map[string]any)
	if !ok {
		return nil
	}
	return dictStrSlice(ac["allowedSourceRanges"])
}

// lbPrivateNetworkOnly reads the privateNetworkOnly flag out of a load
// balancer's `options` dict, the canonical "no public address" signal that
// applies to both load balancer products.
func lbPrivateNetworkOnly(options any) bool {
	opts, ok := options.(map[string]any)
	if !ok {
		return false
	}
	return dictBool(opts["privateNetworkOnly"])
}

// lbExposure computes the three exposure booleans for a load balancer from its
// public address, its privateNetworkOnly flag, and the access-control
// allow-list. The load balancer is internet-reachable when it carries a public
// address and the allow-list admits any source address.
func lbExposure(externalAddress string, privateNetworkOnly bool, options any) (internetReachable, hasPublicIp, allowsIngress bool) {
	hasPublicIp = !privateNetworkOnly && strings.TrimSpace(externalAddress) != ""
	allowsIngress = aclAllowsAnyAddress(lbAccessControlRanges(options))
	internetReachable = hasPublicIp && allowsIngress
	return
}

// dbaasInstanceReachable reports whether a DBaaS-style managed instance
// (OpenSearch, MariaDB, Redis, RabbitMQ, LogMe) is reachable from the internet.
// These instances surface their networking through the free-form `parameters`
// blob, and the SDK's InstanceParameters model documents exactly one network
// key on it: `sgw_acl`, the comma-separated CIDR allow-list ("IP networks
// which are allowed to access this instance"). The instance is reachable when
// that list admits any address, or is absent.
//
// An `enable_public_access` key is honored only when the API actually sends
// it: an explicit false short-circuits to "not reachable". No engine's
// InstanceParameters model declares the key, so it is usually absent, and an
// absent key must not be read as false. Doing so reported every CF-broker
// instance as unreachable regardless of its allow-list, which is the
// reassuring answer and the wrong one.
func dbaasInstanceReachable(parameters any) bool {
	params, ok := parameters.(map[string]any)
	if !ok {
		return false
	}
	if v, present := params["enable_public_access"]; present && !dictBool(v) {
		return false
	}
	return aclAllowsAnyAddress(dictStrSlice(params["sgw_acl"]))
}

// flexInstanceReachable reports whether a Flex managed database (Postgres,
// MongoDB, SQLServer) is reachable from the internet. These services expose
// their connection allow-list directly as an ACL CIDR list, and the instance is
// internet-reachable only when the entries of that list, taken together, admit
// the internet (see netx.AdmitsInternet).
//
// Unlike the DBaaS and load-balancer paths — which gate on an explicit
// enable_public_access / public-IP signal before consulting the allow-list —
// the Flex SDK exposes no public-endpoint flag (see postgresflex.Instance,
// which carries only an ACL). An *empty* ACL is therefore deliberately NOT
// treated as internet-open here: doing so would report a false positive for a
// VPC-only instance, or one whose ACL simply has not been populated, that is not
// actually reachable from the public internet.
func flexInstanceReachable(acl []any) bool {
	ranges := make([]string, 0, len(acl))
	for _, a := range acl {
		if s, ok := a.(string); ok {
			ranges = append(ranges, s)
		}
	}
	return netx.CoversInternet(ranges...)
}

// flexScopedReachable adds the instance's network access scope, which the v3
// Postgres and SQLServer Flex APIs report, to the ACL check. An instance
// scoped to a STACKIT Network Area (SNA) has no public endpoint, so its ACL
// cannot open it to the internet. A nil scope means the scope is unknown, and
// the ACL alone decides, as it did before the scope was available.
func flexScopedReachable(scope *string, acl []any) bool {
	if scope != nil && !strings.EqualFold(*scope, "PUBLIC") {
		return false
	}
	return flexInstanceReachable(acl)
}

// knownAccessScope returns the access scope when the service reported one, and
// nil when it is null or could not be read, so a failed scope read falls back
// to the ACL check instead of failing the exposure verdict.
func knownAccessScope(field *plugin.TValue[string]) *string {
	if field.Error != nil || field.State&plugin.StateIsNull != 0 {
		return nil
	}
	return &field.Data
}

// loadBalancerExposure builds the network-exposure breakdown for a legacy
// load balancer. The access-control allow-list takes the place of a security
// group; openIngressRules is empty because the legacy LB has no per-rule model.
func (c *mqlStackitLoadBalancer) exposure() (*mqlStackitNetworkExposure, error) {
	name := c.GetName()
	if name.Error != nil {
		return nil, name.Error
	}
	ext := c.GetExternalAddress()
	if ext.Error != nil {
		return nil, ext.Error
	}
	pno := c.GetPrivateNetworkOnly()
	if pno.Error != nil {
		return nil, pno.Error
	}
	opts := c.GetOptions()
	if opts.Error != nil {
		return nil, opts.Error
	}

	reachable, hasPublicIp, allows := lbExposure(ext.Data, pno.Data, opts.Data)
	return newNetworkExposure(c.MqlRuntime,
		"stackit.loadBalancer/"+name.Data+"/exposure",
		reachable, hasPublicIp, allows)
}

// exposure builds the network-exposure breakdown for an Application Load
// Balancer, mirroring the legacy load balancer's access-control model.
//
// Note: unlike the legacy load balancer (which surfaces privateNetworkOnly as a
// top-level field), the ALB carries the flag inside its `options` blob, so it is
// read via lbPrivateNetworkOnly(opts.Data). If the ALB API ever promotes the
// flag to a top-level field, switch to that accessor here.
func (c *mqlStackitAlbLoadBalancer) exposure() (*mqlStackitNetworkExposure, error) {
	name := c.GetName()
	if name.Error != nil {
		return nil, name.Error
	}
	ext := c.GetExternalAddress()
	if ext.Error != nil {
		return nil, ext.Error
	}
	opts := c.GetOptions()
	if opts.Error != nil {
		return nil, opts.Error
	}

	reachable, hasPublicIp, allows := lbExposure(ext.Data, lbPrivateNetworkOnly(opts.Data), opts.Data)
	return newNetworkExposure(c.MqlRuntime,
		"stackit.alb.loadBalancer/"+name.Data+"/exposure",
		reachable, hasPublicIp, allows)
}

// newNetworkExposure creates a stackit.network.exposure resource with no
// security-group rule list — used by load balancers, whose internet gate is an
// access-control allow-list rather than discrete security-group rules.
func newNetworkExposure(runtime *plugin.Runtime, id string, internetReachable, hasPublicIp, allowsIngress bool) (*mqlStackitNetworkExposure, error) {
	res, err := CreateResource(runtime, "stackit.network.exposure", map[string]*llx.RawData{
		"__id":                       llx.StringData(id),
		"internetReachable":          llx.BoolData(internetReachable),
		"hasPublicIp":                llx.BoolData(hasPublicIp),
		"securityGroupAllowsIngress": llx.BoolData(allowsIngress),
		"openIngressRules":           llx.ArrayData([]any{}, types.Resource("stackit.securityGroup.rule")),
	})
	if err != nil {
		return nil, err
	}
	return res.(*mqlStackitNetworkExposure), nil
}

// ---- Flex managed databases (ACL-based) ----

func (c *mqlStackitPostgresFlexInstance) internetReachable() (bool, error) {
	d, err := c.fetchDetail()
	if err != nil {
		return false, err
	}
	if d == nil {
		return false, errFlexReachabilityUnknown
	}
	acl := c.GetAcl()
	if acl.Error != nil {
		return false, acl.Error
	}
	return flexScopedReachable(knownAccessScope(c.GetAccessScope()), acl.Data), nil
}

func (c *mqlStackitMongoDbFlexInstance) internetReachable() (bool, error) {
	d, err := c.fetchDetail()
	if err != nil {
		return false, err
	}
	if d == nil {
		return false, errFlexReachabilityUnknown
	}
	acl := c.GetAcl()
	if acl.Error != nil {
		return false, acl.Error
	}
	return flexInstanceReachable(acl.Data), nil
}

func (c *mqlStackitSqlServerFlexInstance) internetReachable() (bool, error) {
	d, err := c.fetchDetail()
	if err != nil {
		return false, err
	}
	if d == nil {
		return false, errFlexReachabilityUnknown
	}
	acl := c.GetAcl()
	if acl.Error != nil {
		return false, acl.Error
	}
	return flexScopedReachable(knownAccessScope(c.GetAccessScope()), acl.Data), nil
}

// ---- DBaaS managed instances (parameters-based) ----

func (c *mqlStackitOpenSearchInstance) internetReachable() (bool, error) {
	params := c.GetParameters()
	if params.Error != nil {
		return false, params.Error
	}
	return dbaasInstanceReachable(params.Data), nil
}

func (c *mqlStackitMariaDbInstance) internetReachable() (bool, error) {
	params := c.GetParameters()
	if params.Error != nil {
		return false, params.Error
	}
	return dbaasInstanceReachable(params.Data), nil
}

func (c *mqlStackitRedisInstance) internetReachable() (bool, error) {
	params := c.GetParameters()
	if params.Error != nil {
		return false, params.Error
	}
	return dbaasInstanceReachable(params.Data), nil
}

func (c *mqlStackitRabbitMqInstance) internetReachable() (bool, error) {
	params := c.GetParameters()
	if params.Error != nil {
		return false, params.Error
	}
	return dbaasInstanceReachable(params.Data), nil
}

func (c *mqlStackitLogMeInstance) internetReachable() (bool, error) {
	params := c.GetParameters()
	if params.Error != nil {
		return false, params.Error
	}
	return dbaasInstanceReachable(params.Data), nil
}

// aclInternetReachable judges an allow-list whose empty form the service does
// not document. known is false for an empty (or all-blank) list, so the
// caller reports null rather than guessing; otherwise reachable says whether
// the entries together admit every internet address.
func aclInternetReachable(ranges []string) (reachable, known bool) {
	entries := make([]string, 0, len(ranges))
	for _, r := range ranges {
		if strings.TrimSpace(r) != "" {
			entries = append(entries, r)
		}
	}
	if len(entries) == 0 {
		return false, false
	}
	return netx.CoversInternet(entries...), true
}

// aclFieldReachable applies aclInternetReachable to an ACL list field that has
// already been resolved, and sets the predicate null when the list is empty.
func aclFieldReachable(acl *plugin.TValue[[]any], field *plugin.TValue[bool]) (bool, error) {
	if acl.Error != nil {
		return false, acl.Error
	}
	ranges := make([]string, 0, len(acl.Data))
	for _, a := range acl.Data {
		if s, ok := a.(string); ok {
			ranges = append(ranges, s)
		}
	}
	reachable, known := aclInternetReachable(ranges)
	if !known {
		return nullBool(field)
	}
	return reachable, nil
}

func (c *mqlStackitSecretsManagerInstance) internetReachable() (bool, error) {
	return aclFieldReachable(c.GetAcls(), &c.InternetReachable)
}

func (c *mqlStackitObservabilityInstance) internetReachable() (bool, error) {
	return aclFieldReachable(c.GetAcl(), &c.InternetReachable)
}
