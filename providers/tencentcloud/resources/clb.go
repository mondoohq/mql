// Copyright Mondoo, Inc. 2024, 2027
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"strconv"

	clb "github.com/tencentcloud/tencentcloud-sdk-go/tencentcloud/clb/v20180317"
	"github.com/tencentcloud/tencentcloud-sdk-go/tencentcloud/common"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/tencentcloud/connection"
	"go.mondoo.com/mql/types"
)

func fetchLoadBalancers(c *clb.Client) ([]*clb.LoadBalancer, error) {
	return pageAll(regionalPageSize, func(lb *clb.LoadBalancer) string { return strVal(lb.LoadBalancerId) },
		func(page, size uint64) ([]*clb.LoadBalancer, uint64, error) {
			req := clb.NewDescribeLoadBalancersRequest()
			req.Offset, req.Limit = common.Int64Ptr(int64(offsetPage(page, size))), common.Int64Ptr(int64(size))
			resp, err := c.DescribeLoadBalancers(req)
			if err != nil || resp.Response == nil {
				return nil, 0, err
			}
			return nonNil(resp.Response.LoadBalancerSet), u64(resp.Response.TotalCount), nil
		})
}

func fetchListeners(c *clb.Client, lbID string) ([]*clb.Listener, error) {
	req := clb.NewDescribeListenersRequest()
	req.LoadBalancerId = common.StringPtr(lbID)
	resp, err := c.DescribeListeners(req)
	if err != nil || resp.Response == nil {
		return nil, err
	}
	return nonNil(resp.Response.Listeners), nil
}

func (r *mqlTencentcloudClb) id() (string, error) {
	return "tencentcloud.clb", nil
}

type mqlTencentcloudClbInternal struct {
	lbIdx idIndex[*mqlTencentcloudClbLoadBalancer]
}

// loadBalancerByID looks a load balancer up in the cached list. It returns nil
// for an empty ID and for a load balancer outside the regions in scope.
func loadBalancerByID(runtime *plugin.Runtime, id string) (*mqlTencentcloudClbLoadBalancer, error) {
	if id == "" {
		return nil, nil
	}
	res, err := CreateResource(runtime, "tencentcloud.clb", map[string]*llx.RawData{})
	if err != nil {
		return nil, err
	}
	root := res.(*mqlTencentcloudClb)
	idx, err := root.lbIdx.get(root.GetLoadBalancers(), func(l *mqlTencentcloudClbLoadBalancer) string { return l.LoadBalancerId.Data })
	if err != nil {
		return nil, err
	}
	return idx[id], nil
}

type mqlTencentcloudClbLoadBalancerInternal struct {
	cacheVpcID            string
	cacheSubnetID         string
	cacheSecurityGroupIDs []string
}

func (r *mqlTencentcloudClb) loadBalancers() ([]any, error) {
	conn := r.MqlRuntime.Connection.(*connection.TencentcloudConnection)
	return perRegion(r.MqlRuntime, "clb:DescribeLoadBalancers", func(region string) ([]any, error) {
		client, err := conn.CLB(region)
		if err != nil {
			return nil, err
		}
		lbs, err := fetchLoadBalancers(client)
		if err != nil {
			return nil, err
		}
		res := make([]any, 0, len(lbs))
		for _, lb := range lbs {
			created, err := CreateResource(r.MqlRuntime, "tencentcloud.clb.loadBalancer", loadBalancerArgs(region, lb))
			if err != nil {
				return nil, err
			}
			mlb := created.(*mqlTencentcloudClbLoadBalancer)
			mlb.cacheVpcID = strVal(lb.VpcId)
			mlb.cacheSubnetID = strVal(lb.SubnetId)
			for _, sg := range lb.SecureGroups {
				if sg != nil && *sg != "" {
					mlb.cacheSecurityGroupIDs = append(mlb.cacheSecurityGroupIDs, *sg)
				}
			}
			res = append(res, mlb)
		}
		return res, nil
	})
}

// clbStatus names the documented Status codes: 0 while the load balancer is
// being created, 1 once it runs. An undocumented code is reported as its
// number.
func clbStatus(v *uint64) string {
	if v == nil {
		return ""
	}
	switch *v {
	case 0:
		return "creating"
	case 1:
		return "running"
	}
	return strconv.FormatUint(*v, 10)
}

// clbAttributeDeleteProtect is the attribute flag of a load balancer with
// deletion protection.
const clbAttributeDeleteProtect = "DeleteProtect"

// clbDeleteProtection reports whether the attribute flags hold the deletion
// protection flag. It is nil when the API reports no flag list, since that
// says nothing about the protection.
func clbDeleteProtection(flags []*string) *bool {
	if flags == nil {
		return nil
	}
	on := false
	for _, f := range flags {
		if f != nil && *f == clbAttributeDeleteProtect {
			on = true
		}
	}
	return &on
}

func loadBalancerArgs(region string, lb *clb.LoadBalancer) map[string]*llx.RawData {
	networkType := strVal(lb.LoadBalancerType)
	return map[string]*llx.RawData{
		"__id":                    llx.StringData("tencentcloud.clb.loadBalancer/" + region + "/" + strVal(lb.LoadBalancerId)),
		"loadBalancerId":          llx.StringDataPtr(lb.LoadBalancerId),
		"name":                    llx.StringDataPtr(lb.LoadBalancerName),
		"region":                  llx.StringData(region),
		"networkType":             llx.StringData(networkType),
		"public":                  llx.BoolData(networkType == "OPEN"),
		"vips":                    llx.ArrayData(strSlice(lb.LoadBalancerVips), types.String),
		"ipv6Address":             llx.StringDataPtr(lb.AddressIPv6),
		"domain":                  llx.StringDataPtr(lb.LoadBalancerDomain),
		"addressIpVersion":        llx.StringDataPtr(lb.AddressIPVersion),
		"status":                  llx.StringData(clbStatus(lb.Status)),
		"passToTarget":            llx.BoolDataPtr(lb.LoadBalancerPassToTarget),
		"loggingEnabled":          llx.BoolData(strVal(lb.LogSetId) != "" && strVal(lb.LogTopicId) != ""),
		"logSetId":                llx.StringDataPtr(nonEmpty(lb.LogSetId)),
		"logTopicId":              llx.StringDataPtr(nonEmpty(lb.LogTopicId)),
		"attributeFlags":          llx.ArrayData(strSlice(lb.AttributeFlags), types.String),
		"deleteProtectionEnabled": llx.BoolDataPtr(clbDeleteProtection(lb.AttributeFlags)),
		"blocked":                 llx.BoolDataPtr(lb.IsBlock),
		"projectId":               llx.IntData(u64Val(lb.ProjectId)),
		"createdAt":               llx.TimeDataPtr(parseTencentTime(lb.CreateTime)),
		"tags":                    llx.MapData(tagMap(lb.Tags, func(t *clb.TagInfo) (*string, *string) { return t.TagKey, t.TagValue }), types.String),
	}
}

func (r *mqlTencentcloudClbLoadBalancer) vpc() (*mqlTencentcloudVpcVpc, error) {
	v, err := vpcByID(r.MqlRuntime, r.cacheVpcID)
	if err != nil {
		return nil, err
	}
	if v == nil {
		r.Vpc.State = plugin.StateIsSet | plugin.StateIsNull
	}
	return v, nil
}

func (r *mqlTencentcloudClbLoadBalancer) subnet() (*mqlTencentcloudVpcSubnet, error) {
	s, err := subnetByID(r.MqlRuntime, r.cacheSubnetID)
	if err != nil {
		return nil, err
	}
	if s == nil {
		r.Subnet.State = plugin.StateIsSet | plugin.StateIsNull
	}
	return s, nil
}

func (r *mqlTencentcloudClbLoadBalancer) securityGroups() ([]any, error) {
	return securityGroupsByID(r.MqlRuntime, r.cacheSecurityGroupIDs)
}

type mqlTencentcloudClbListenerInternal struct {
	cacheCertificateID         string
	cacheCertificateIDs        []string
	cacheClientCaCertificateID string
	// cacheRules holds the forwarding rules the listener listing returned.
	cacheRules []*clb.RuleOutput
	// lb is the load balancer that listed the listener.
	lb *mqlTencentcloudClbLoadBalancer
}

func (r *mqlTencentcloudClbLoadBalancer) listeners() ([]any, error) {
	client, err := r.MqlRuntime.Connection.(*connection.TencentcloudConnection).CLB(r.Region.Data)
	if err != nil {
		return nil, err
	}
	listeners, err := fetchListeners(client, r.LoadBalancerId.Data)
	if err != nil {
		return nil, classifyError(err, "clb:DescribeListeners")
	}
	res := make([]any, 0, len(listeners))
	for _, l := range listeners {
		created, err := CreateResource(r.MqlRuntime, "tencentcloud.clb.listener", listenerArgs(l))
		if err != nil {
			return nil, err
		}
		ml := created.(*mqlTencentcloudClbListener)
		if l.Certificate != nil {
			ml.cacheCertificateID = strVal(l.Certificate.CertId)
			ml.cacheClientCaCertificateID = strVal(l.Certificate.CertCaId)
		}
		ml.cacheCertificateIDs = clbCertificateIDs(l.Certificate)
		ml.cacheRules = nonNil(l.Rules)
		ml.lb = r
		res = append(res, ml)
	}
	return res, nil
}

// clbSSLModeMutual and clbSSLModeUnidirectional are the documented values of
// CertificateOutput.SSLMode.
const (
	clbSSLModeMutual         = "MUTUAL"
	clbSSLModeUnidirectional = "UNIDIRECTIONAL"
)

// clbMutualTLS reports whether the certificate block asks for mutual
// authentication. It is nil without a certificate block and for a mode other
// than the two documented ones.
func clbMutualTLS(c *clb.CertificateOutput) *bool {
	if c == nil {
		return nil
	}
	var mutual bool
	switch strVal(c.SSLMode) {
	case clbSSLModeMutual:
		mutual = true
	case clbSSLModeUnidirectional:
	default:
		return nil
	}
	return &mutual
}

// clbCertificateIDs lists the server certificates of a certificate block: the
// certificate first, then the additional ones, each ID once.
func clbCertificateIDs(c *clb.CertificateOutput) []string {
	ids := []string{}
	if c == nil {
		return ids
	}
	seen := map[string]bool{}
	for _, id := range append([]*string{c.CertId}, c.ExtCertIds...) {
		if id == nil || *id == "" || seen[*id] {
			continue
		}
		seen[*id] = true
		ids = append(ids, *id)
	}
	return ids
}

// clbCertificateArgs holds the TLS fields a listener and a forwarding rule
// share, apart from sslMode.
func clbCertificateArgs(c *clb.CertificateOutput, args map[string]*llx.RawData) {
	var verifyClient, caID *string
	if c != nil {
		verifyClient, caID = c.SSLVerifyClient, c.CertCaId
	}
	args["mutualTlsEnabled"] = llx.BoolDataPtr(clbMutualTLS(c))
	args["sslVerifyClient"] = llx.StringDataPtr(nonEmpty(verifyClient))
	args["certificateIds"] = llx.ArrayData(stringsToAny(clbCertificateIDs(c)), types.String)
	args["clientCaCertificateId"] = llx.StringDataPtr(nonEmpty(caID))
}

// clbSwitch reads a switch the API reports as 1 (on) or 0 (off). It is nil
// when the API does not report the switch, and for any other number.
func clbSwitch(v *int64) *bool {
	if v == nil || (*v != 0 && *v != 1) {
		return nil
	}
	on := *v == 1
	return &on
}

// clbHealthCheckEnabled is nil when the API reports no health check block.
func clbHealthCheckEnabled(h *clb.HealthCheck) *bool {
	if h == nil {
		return nil
	}
	return clbSwitch(h.HealthSwitch)
}

func listenerArgs(l *clb.Listener) map[string]*llx.RawData {
	var sslMode string
	if l.Certificate != nil {
		sslMode = strVal(l.Certificate.SSLMode)
	}
	args := map[string]*llx.RawData{
		"__id":                         llx.StringData("tencentcloud.clb.listener/" + strVal(l.ListenerId)),
		"listenerId":                   llx.StringDataPtr(l.ListenerId),
		"name":                         llx.StringDataPtr(l.ListenerName),
		"protocol":                     llx.StringDataPtr(l.Protocol),
		"port":                         llx.IntDataPtr(l.Port),
		"endPort":                      llx.IntData(i64Val(l.EndPort)),
		"sslMode":                      llx.StringData(sslMode),
		"sniEnabled":                   llx.BoolData(i64Val(l.SniSwitch) == 1),
		"createdAt":                    llx.TimeDataPtr(parseTencentTime(l.CreateTime)),
		"healthCheckEnabled":           llx.BoolDataPtr(clbHealthCheckEnabled(l.HealthCheck)),
		"keepaliveEnabled":             llx.BoolDataPtr(clbSwitch(l.KeepaliveEnable)),
		"targetType":                   llx.StringDataPtr(nonEmpty(l.TargetType)),
		"scheduler":                    llx.StringDataPtr(nonEmpty(l.Scheduler)),
		"idleConnectTimeoutSeconds":    llx.IntDataPtr(l.IdleConnectTimeout),
		"deregisterTargetResetEnabled": llx.BoolDataPtr(l.DeregisterTargetRst),
	}
	clbCertificateArgs(l.Certificate, args)
	return args
}

func (r *mqlTencentcloudClbListener) certificate() (*mqlTencentcloudSslCertificate, error) {
	c, err := sslCertificateByID(r.MqlRuntime, r.cacheCertificateID)
	if err != nil {
		return nil, err
	}
	if c == nil {
		r.Certificate.State = plugin.StateIsSet | plugin.StateIsNull
	}
	return c, nil
}

func (r *mqlTencentcloudClbListener) certificates() ([]any, error) {
	return sslCertificatesByID(r.MqlRuntime, r.cacheCertificateIDs)
}

func (r *mqlTencentcloudClbListener) clientCaCertificate() (*mqlTencentcloudSslCertificate, error) {
	c, err := sslCertificateByID(r.MqlRuntime, r.cacheClientCaCertificateID)
	if err != nil {
		return nil, err
	}
	if c == nil {
		r.ClientCaCertificate.State = plugin.StateIsSet | plugin.StateIsNull
	}
	return c, nil
}

type mqlTencentcloudClbListenerRuleInternal struct {
	cacheCertificateIDs        []string
	cacheClientCaCertificateID string
	// cacheRedirectListenerID and cacheRedirectLocationID name the rule this
	// rule redirects to; both are empty for a rule that does not redirect.
	cacheRedirectListenerID string
	cacheRedirectLocationID string
	// cacheListenerID is the listener that listed the rule.
	cacheListenerID string
	// lb is the load balancer the rule belongs to. A redirect target is
	// looked up in its listeners, and the backends of the rule in its
	// backend bindings.
	lb *mqlTencentcloudClbLoadBalancer
}

func (r *mqlTencentcloudClbListener) rules() ([]any, error) {
	// The load balancer is part of the ID because the listener ID alone
	// does not say which region the rule is in.
	scope := r.ListenerId.Data
	if r.lb != nil {
		scope = r.lb.Region.Data + "/" + r.lb.LoadBalancerId.Data + "/" + scope
	}
	res := make([]any, 0, len(r.cacheRules))
	for _, rule := range r.cacheRules {
		created, err := CreateResource(r.MqlRuntime, "tencentcloud.clb.listener.rule", listenerRuleArgs(scope, rule))
		if err != nil {
			return nil, err
		}
		mr := created.(*mqlTencentcloudClbListenerRule)
		mr.cacheCertificateIDs = clbCertificateIDs(rule.Certificate)
		if rule.Certificate != nil {
			mr.cacheClientCaCertificateID = strVal(rule.Certificate.CertCaId)
		}
		mr.cacheRedirectListenerID, mr.cacheRedirectLocationID = clbRedirectTarget(rule.RewriteTarget)
		mr.cacheListenerID = r.ListenerId.Data
		mr.lb = r.lb
		res = append(res, mr)
	}
	return res, nil
}

// clbRedirectTarget returns the listener and the rule a rule redirects to.
// The API fills the target rule only when a redirect is configured, so a
// target without a rule ID is no redirect.
func clbRedirectTarget(t *clb.RewriteTarget) (listenerID, locationID string) {
	if t == nil || strVal(t.TargetLocationId) == "" {
		return "", ""
	}
	return strVal(t.TargetListenerId), *t.TargetLocationId
}

// clbQuicStatusActive and clbQuicStatusInactive are the documented values of
// RuleOutput.QuicStatus.
const (
	clbQuicStatusActive   = "QUIC_ACTIVE"
	clbQuicStatusInactive = "QUIC_INACTIVE"
)

// clbQuicEnabled is nil when the API reports no QUIC status, and for a status
// other than the two documented ones.
func clbQuicEnabled(status *string) *bool {
	var on bool
	switch strVal(status) {
	case clbQuicStatusActive:
		on = true
	case clbQuicStatusInactive:
	default:
		return nil
	}
	return &on
}

func listenerRuleArgs(scope string, rule *clb.RuleOutput) map[string]*llx.RawData {
	var sslMode, redirectType *string
	if rule.Certificate != nil {
		sslMode = rule.Certificate.SSLMode
	}
	var redirectCode *int64
	if _, target := clbRedirectTarget(rule.RewriteTarget); target != "" {
		redirectCode, redirectType = rule.RewriteTarget.RewriteCode, rule.RewriteTarget.RewriteType
	}
	args := map[string]*llx.RawData{
		"__id":               llx.StringData("tencentcloud.clb.listener.rule/" + scope + "/" + strVal(rule.LocationId)),
		"locationId":         llx.StringDataPtr(rule.LocationId),
		"domain":             llx.StringDataPtr(nonEmpty(rule.Domain)),
		"domains":            llx.ArrayData(strSlice(rule.Domains), types.String),
		"url":                llx.StringDataPtr(nonEmpty(rule.Url)),
		"isDefault":          llx.BoolDataPtr(rule.DefaultServer),
		"http2Enabled":       llx.BoolDataPtr(rule.Http2),
		"quicEnabled":        llx.BoolDataPtr(clbQuicEnabled(rule.QuicStatus)),
		"forwardType":        llx.StringDataPtr(nonEmpty(rule.ForwardType)),
		"scheduler":          llx.StringDataPtr(nonEmpty(rule.Scheduler)),
		"targetType":         llx.StringDataPtr(nonEmpty(rule.TargetType)),
		"healthCheckEnabled": llx.BoolDataPtr(clbHealthCheckEnabled(rule.HealthCheck)),
		"sslMode":            llx.StringDataPtr(nonEmpty(sslMode)),
		"redirectCode":       llx.IntDataPtr(redirectCode),
		"redirectType":       llx.StringDataPtr(nonEmpty(redirectType)),
		"createdAt":          llx.TimeDataPtr(parseTencentTime(rule.CreateTime)),
	}
	clbCertificateArgs(rule.Certificate, args)
	return args
}

func (r *mqlTencentcloudClbListenerRule) certificates() ([]any, error) {
	return sslCertificatesByID(r.MqlRuntime, r.cacheCertificateIDs)
}

func (r *mqlTencentcloudClbListenerRule) clientCaCertificate() (*mqlTencentcloudSslCertificate, error) {
	c, err := sslCertificateByID(r.MqlRuntime, r.cacheClientCaCertificateID)
	if err != nil {
		return nil, err
	}
	if c == nil {
		r.ClientCaCertificate.State = plugin.StateIsSet | plugin.StateIsNull
	}
	return c, nil
}

// redirectsTo resolves the redirect target among the rules the load
// balancer's listener listing already returned, so it costs no API call.
func (r *mqlTencentcloudClbListenerRule) redirectsTo() (*mqlTencentcloudClbListenerRule, error) {
	if r.cacheRedirectLocationID != "" && r.lb != nil {
		listeners := r.lb.GetListeners()
		if listeners.Error != nil {
			return nil, listeners.Error
		}
		for _, l := range listeners.Data {
			ml, ok := l.(*mqlTencentcloudClbListener)
			if !ok || !clbRedirectListenerMatches(r.cacheRedirectListenerID, ml.ListenerId.Data) {
				continue
			}
			rules := ml.GetRules()
			if rules.Error != nil {
				return nil, rules.Error
			}
			for _, candidate := range rules.Data {
				if mr, ok := candidate.(*mqlTencentcloudClbListenerRule); ok && mr.LocationId.Data == r.cacheRedirectLocationID {
					return mr, nil
				}
			}
		}
	}
	r.RedirectsTo.State = plugin.StateIsSet | plugin.StateIsNull
	return nil, nil
}

// clbRedirectListenerMatches reports whether a listener can hold the redirect
// target. A redirect that names no target listener is looked up in every
// listener of the load balancer.
func clbRedirectListenerMatches(targetListenerID, listenerID string) bool {
	return targetListenerID == "" || targetListenerID == listenerID
}

// initTencentcloudClbLoadBalancer resolves a load balancer by loadBalancerId
// through the cached load balancer list.
func initTencentcloudClbLoadBalancer(runtime *plugin.Runtime, args map[string]*llx.RawData) (map[string]*llx.RawData, plugin.Resource, error) {
	return selectFromList("tencentcloud.clb.loadBalancer", args,
		rootList(runtime, "tencentcloud.clb", (*mqlTencentcloudClb).GetLoadBalancers),
		selector[*mqlTencentcloudClbLoadBalancer]{"loadBalancerId", func(l *mqlTencentcloudClbLoadBalancer) any { return l.LoadBalancerId.Data }},
	)
}
