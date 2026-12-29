// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"fmt"
	"strings"

	slbclient "github.com/alibabacloud-go/slb-20140515/v4/client"
	tea "github.com/alibabacloud-go/tea/tea"

	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/alicloud/connection"
	"go.mondoo.com/mql/types"
)

// mqlAlicloudSlbTlsCipherPolicyInternal keeps the listeners the listing
// reported as using the policy, as lbId/protocol/port keys, so listeners can
// be resolved without another call to ListTLSCipherPolicies.
type mqlAlicloudSlbTlsCipherPolicyInternal struct {
	relatedListeners map[string]struct{}
}

func (r *mqlAlicloudSlbTlsCipherPolicy) id() (string, error) {
	return r.RegionId.Data + "/" + r.InstanceId.Data, nil
}

// slbListenerKey builds the key that identifies a CLB listener within its load
// balancer. ListTLSCipherPolicies reports the protocol in upper case (HTTPS)
// where DescribeLoadBalancerListeners reports it in lower case, so the
// protocol is normalized.
func slbListenerKey(loadBalancerID, protocol string, port int64) string {
	return fmt.Sprintf("%s/%s/%d", loadBalancerID, strings.ToLower(protocol), port)
}

// slbTlsCipherPolicyArgs builds the alicloud.slb.tlsCipherPolicy arguments for
// one record of ListTLSCipherPolicies, along with the keys of the listeners the
// record names.
func slbTlsCipherPolicyArgs(region string, p *slbclient.ListTLSCipherPoliciesResponseBodyTLSCipherPolicies) (map[string]*llx.RawData, map[string]struct{}) {
	related := map[string]struct{}{}
	for _, l := range p.RelateListeners {
		if l == nil || tea.StringValue(l.LoadBalancerId) == "" {
			continue
		}
		related[slbListenerKey(tea.StringValue(l.LoadBalancerId), tea.StringValue(l.Protocol), int64(tea.Int32Value(l.Port)))] = struct{}{}
	}
	args := map[string]*llx.RawData{
		"__id":        llx.StringData(region + "/" + tea.StringValue(p.InstanceId)),
		"regionId":    llx.StringData(region),
		"instanceId":  llx.StringDataPtr(p.InstanceId),
		"name":        llx.StringDataPtr(p.Name),
		"status":      llx.StringDataPtr(p.Status),
		"createTime":  llx.TimeDataPtr(acrEpochMillis(p.CreateTime)),
		"tlsVersions": llx.ArrayData(strPtrsToAny(p.TLSVersions), types.String),
		"ciphers":     llx.ArrayData(strPtrsToAny(p.Ciphers), types.String),
	}
	return args, related
}

// slbTlsCipherPoliciesNextPage returns the token of the next page of
// ListTLSCipherPolicies and whether there is one. A page that reports itself
// as the last, carries no token, or repeats the token it was requested with
// ends the walk, so a stuck cursor cannot loop forever.
func slbTlsCipherPoliciesNextPage(prev string, body *slbclient.ListTLSCipherPoliciesResponseBody) (string, bool) {
	next := tea.StringValue(body.NextToken)
	if next == "" || next == prev {
		return "", false
	}
	if body.IsTruncated != nil && !*body.IsTruncated {
		return "", false
	}
	return next, true
}

// tlsCipherPolicies enumerates the account's custom CLB TLS policies across
// every scanned region. A region that is not activated, or that the
// credentials may not read, is skipped rather than failing the whole listing.
func (r *mqlAlicloudSlb) tlsCipherPolicies() ([]any, error) {
	conn := r.MqlRuntime.Connection.(*connection.AlicloudConnection)
	regions, err := conn.GetRegions()
	if err != nil {
		return nil, err
	}

	res := []any{}
	sweep := newRegionSweep("CLB TLS policy", "slb:ListTLSCipherPolicies")
	for _, region := range regions {
		client, err := conn.SlbClient(region)
		if err != nil {
			return nil, err
		}

		req := &slbclient.ListTLSCipherPoliciesRequest{
			RegionId:        new(region),
			IncludeListener: tea.Bool(true),
			MaxItems:        tea.Int32(lbPageSize),
		}
		for {
			resp, err := client.ListTLSCipherPolicies(req)
			if err != nil {
				if err := sweep.failed(region, err); err != nil {
					return nil, err
				}
				break
			}
			sweep.answered(region)
			if resp == nil || resp.Body == nil {
				break
			}
			for _, p := range resp.Body.TLSCipherPolicies {
				if p == nil || tea.StringValue(p.InstanceId) == "" {
					continue
				}
				args, related := slbTlsCipherPolicyArgs(region, p)
				resource, err := CreateResource(r.MqlRuntime, "alicloud.slb.tlsCipherPolicy", args)
				if err != nil {
					return nil, err
				}
				resource.(*mqlAlicloudSlbTlsCipherPolicy).relatedListeners = related
				res = append(res, resource)
			}
			next, more := slbTlsCipherPoliciesNextPage(tea.StringValue(req.NextToken), resp.Body)
			if !more {
				break
			}
			req.NextToken = new(next)
		}
	}
	return sweep.result(res, &r.TlsCipherPolicies)
}

// listeners resolves the listeners that use the policy by walking the load
// balancers the listing named, which alicloud.slb.loadBalancers fetches once
// for the scan.
func (r *mqlAlicloudSlbTlsCipherPolicy) listeners() ([]any, error) {
	if len(r.relatedListeners) == 0 {
		return []any{}, nil
	}
	lbIDs := map[string]struct{}{}
	for key := range r.relatedListeners {
		lbID, _, _ := strings.Cut(key, "/")
		lbIDs[lbID] = struct{}{}
	}

	slb, err := CreateResource(r.MqlRuntime, "alicloud.slb", map[string]*llx.RawData{})
	if err != nil {
		return nil, err
	}
	lbs := slb.(*mqlAlicloudSlb).GetLoadBalancers()
	if lbs.Error != nil {
		return nil, lbs.Error
	}

	res := []any{}
	for _, entry := range lbs.Data {
		lb, ok := entry.(*mqlAlicloudSlbLoadBalancer)
		if !ok || lb.region != r.RegionId.Data {
			continue
		}
		if _, wanted := lbIDs[lb.LoadBalancerId.Data]; !wanted {
			continue
		}
		listeners := lb.GetListeners()
		if listeners.Error != nil {
			return nil, listeners.Error
		}
		for _, le := range listeners.Data {
			listener, ok := le.(*mqlAlicloudSlbListener)
			if !ok {
				continue
			}
			key := slbListenerKey(listener.LoadBalancerId.Data, listener.Protocol.Data, listener.ListenerPort.Data)
			if _, match := r.relatedListeners[key]; match {
				res = append(res, listener)
			}
		}
	}
	return res, nil
}

// matchesCustomTlsCipherPolicy reports whether a custom policy is the one a
// listener names. A listener whose region is unknown matches on the policy id
// alone, since custom policy ids are unique across regions.
func matchesCustomTlsCipherPolicy(policyRegion, policyID, listenerRegion, wanted string) bool {
	if wanted == "" || policyID != wanted {
		return false
	}
	return listenerRegion == "" || policyRegion == listenerRegion
}

// customTlsCipherPolicy resolves the custom TLS policy an HTTPS listener names
// in alicloud.slb.tlsCipherPolicies, which is fetched once for the scan. A
// built-in policy name matches no entry and yields null.
func (r *mqlAlicloudSlbListener) customTlsCipherPolicy() (*mqlAlicloudSlbTlsCipherPolicy, error) {
	wanted := r.TlsCipherPolicy.Data
	if wanted == "" {
		r.CustomTlsCipherPolicy.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	listenerRegion := ""
	if r.parentLoadBalancer != nil {
		listenerRegion = r.parentLoadBalancer.region
	}

	slb, err := CreateResource(r.MqlRuntime, "alicloud.slb", map[string]*llx.RawData{})
	if err != nil {
		return nil, err
	}
	policies := slb.(*mqlAlicloudSlb).GetTlsCipherPolicies()
	if policies.Error != nil {
		return nil, policies.Error
	}
	for _, entry := range policies.Data {
		policy, ok := entry.(*mqlAlicloudSlbTlsCipherPolicy)
		if ok && matchesCustomTlsCipherPolicy(policy.RegionId.Data, policy.InstanceId.Data, listenerRegion, wanted) {
			return policy, nil
		}
	}
	r.CustomTlsCipherPolicy.State = plugin.StateIsSet | plugin.StateIsNull
	return nil, nil
}
