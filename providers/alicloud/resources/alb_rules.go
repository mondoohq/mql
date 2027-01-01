// Copyright Mondoo, Inc. 2024, 2027
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"strings"

	albclient "github.com/alibabacloud-go/alb-20200616/v2/client"

	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/alicloud/connection"
	"go.mondoo.com/mql/types"
)

type (
	albRule          = albclient.ListRulesResponseBodyRules
	albRuleAction    = albclient.ListRulesResponseBodyRulesRuleActions
	albRuleCondition = albclient.ListRulesResponseBodyRulesRuleConditions
)

// albRuleDirections are the directions ListRules is asked for. The API lists
// the rules of one direction per call, and of the first when none is given.
var albRuleDirections = []string{"Request", "Response"}

// Header values an InsertHeader action may show: with these value types the
// value names a system variable or a request header. With any other type it
// is text the user wrote, which can be a credential.
const (
	albHeaderValueSystemDefined   = "SystemDefined"
	albHeaderValueReferenceHeader = "ReferenceHeader"
)

// mqlAlicloudAlbRuleInternal caches the identifiers the reference accessors
// resolve.
type mqlAlicloudAlbRuleInternal struct {
	cacheRegion                string
	cacheListenerID            string
	cacheLoadBalancerID        string
	cacheForwardServerGroupIDs []string
}

// dictPut sets a key of a dict to the value a pointer holds. A nil pointer
// sets nothing, and a key that is already set is kept.
func dictPut[T any](item map[string]any, key string, v *T, conv func(T) any) {
	if v == nil {
		return
	}
	if _, ok := item[key]; ok {
		return
	}
	item[key] = conv(*v)
}

func dictPutString(item map[string]any, key string, v *string) {
	dictPut(item, key, v, func(s string) any { return s })
}

func dictPutInt32(item map[string]any, key string, v *int32) {
	dictPut(item, key, v, func(i int32) any { return int64(i) })
}

// dictPutStrings sets a key of a dict to the non-nil strings of a list. An
// empty list sets nothing, and a key that is already set is kept.
func dictPutStrings(item map[string]any, key string, values []*string) {
	if _, ok := item[key]; ok {
		return
	}
	res := []any{}
	for _, v := range values {
		if v != nil {
			res = append(res, *v)
		}
	}
	if len(res) > 0 {
		item[key] = res
	}
}

// albServerGroupTuple is one destination of a forward or mirror action.
func albServerGroupTuple(id *string, weight *int32) map[string]any {
	tuple := map[string]any{}
	dictPutString(tuple, "serverGroupId", id)
	dictPutInt32(tuple, "weight", weight)
	return tuple
}

// albRuleActionDict flattens one action into a dict: its type and order, and
// the settings of every configuration the action carries. A setting the API
// left out gets no key. The content of a fixed response is never included, and
// the value of an inserted header only when it cannot be text the user wrote.
func albRuleActionDict(a *albRuleAction) map[string]any {
	item := map[string]any{}
	dictPutString(item, "type", a.Type)
	dictPutInt32(item, "order", a.Order)

	if c := a.ForwardGroupConfig; c != nil {
		groups := []any{}
		for _, t := range c.ServerGroupTuples {
			if t != nil {
				groups = append(groups, albServerGroupTuple(t.ServerGroupId, t.Weight))
			}
		}
		item["serverGroups"] = groups
		if s := c.ServerGroupStickySession; s != nil {
			dictPut(item, "stickySessionEnabled", s.Enabled, func(b bool) any { return b })
			dictPutInt32(item, "stickySessionTimeoutSeconds", s.Timeout)
		}
	}
	if c := a.RedirectConfig; c != nil {
		dictPutString(item, "protocol", c.Protocol)
		dictPutString(item, "host", c.Host)
		dictPutString(item, "port", c.Port)
		dictPutString(item, "path", c.Path)
		dictPutString(item, "query", c.Query)
		dictPutString(item, "httpCode", c.HttpCode)
	}
	if c := a.FixedResponseConfig; c != nil {
		dictPutString(item, "httpCode", c.HttpCode)
		dictPutString(item, "contentType", c.ContentType)
	}
	if c := a.RewriteConfig; c != nil {
		dictPutString(item, "host", c.Host)
		dictPutString(item, "path", c.Path)
		dictPutString(item, "query", c.Query)
	}
	if c := a.InsertHeaderConfig; c != nil {
		dictPutString(item, "key", c.Key)
		dictPutString(item, "valueType", c.ValueType)
		switch strDeref(c.ValueType) {
		case albHeaderValueSystemDefined, albHeaderValueReferenceHeader:
			dictPutString(item, "value", c.Value)
		}
	}
	if c := a.RemoveHeaderConfig; c != nil {
		dictPutString(item, "key", c.Key)
	}
	if c := a.TrafficLimitConfig; c != nil {
		dictPutInt32(item, "qps", c.QPS)
		dictPutInt32(item, "perIpQps", c.PerIpQps)
	}
	if c := a.TrafficMirrorConfig; c != nil {
		dictPutString(item, "targetType", c.TargetType)
		if c.MirrorGroupConfig != nil {
			if _, ok := item["serverGroups"]; !ok {
				groups := []any{}
				for _, t := range c.MirrorGroupConfig.ServerGroupTuples {
					if t != nil {
						groups = append(groups, albServerGroupTuple(t.ServerGroupId, t.Weight))
					}
				}
				item["serverGroups"] = groups
			}
		}
	}
	if c := a.CorsConfig; c != nil {
		dictPutStrings(item, "allowOrigin", c.AllowOrigin)
		dictPutStrings(item, "allowMethods", c.AllowMethods)
		dictPutStrings(item, "allowHeaders", c.AllowHeaders)
		dictPutStrings(item, "exposeHeaders", c.ExposeHeaders)
		dictPutString(item, "allowCredentials", c.AllowCredentials)
		dictPut(item, "maxAgeSeconds", c.MaxAge, func(i int64) any { return i })
	}
	return item
}

// albRuleActionDicts flattens the actions of a rule, in the order the API
// lists them.
func albRuleActionDicts(actions []*albRuleAction) []any {
	res := []any{}
	for _, a := range actions {
		if a != nil {
			res = append(res, albRuleActionDict(a))
		}
	}
	return res
}

// albRuleConditionDict flattens one condition into a dict: its type and what
// it matches. Hosts, paths, methods, source addresses and response status
// codes are listed. Of a header, cookie or query string condition only the
// names are, since the values compared with can be credentials.
func albRuleConditionDict(c *albRuleCondition) map[string]any {
	item := map[string]any{}
	dictPutString(item, "type", c.Type)

	if cfg := c.HostConfig; cfg != nil {
		dictPutStrings(item, "values", cfg.Values)
	}
	if cfg := c.PathConfig; cfg != nil {
		dictPutStrings(item, "values", cfg.Values)
	}
	if cfg := c.MethodConfig; cfg != nil {
		dictPutStrings(item, "values", cfg.Values)
	}
	if cfg := c.SourceIpConfig; cfg != nil {
		dictPutStrings(item, "values", cfg.Values)
	}
	if cfg := c.ResponseStatusCodeConfig; cfg != nil {
		dictPutStrings(item, "values", cfg.Values)
	}
	if cfg := c.HeaderConfig; cfg != nil {
		dictPutString(item, "key", cfg.Key)
	}
	if cfg := c.ResponseHeaderConfig; cfg != nil {
		dictPutString(item, "key", cfg.Key)
	}
	if cfg := c.CookieConfig; cfg != nil {
		keys := []*string{}
		for _, v := range cfg.Values {
			if v != nil {
				keys = append(keys, v.Key)
			}
		}
		dictPutStrings(item, "keys", keys)
	}
	if cfg := c.QueryStringConfig; cfg != nil {
		keys := []*string{}
		for _, v := range cfg.Values {
			if v != nil {
				keys = append(keys, v.Key)
			}
		}
		dictPutStrings(item, "keys", keys)
	}
	return item
}

// albRuleConditionDicts flattens the conditions of a rule, in the order the
// API lists them.
func albRuleConditionDicts(conditions []*albRuleCondition) []any {
	res := []any{}
	for _, c := range conditions {
		if c != nil {
			res = append(res, albRuleConditionDict(c))
		}
	}
	return res
}

// albRuleHasActions reports whether the rule carries at least one action.
func albRuleHasActions(actions []*albRuleAction) bool {
	for _, a := range actions {
		if a != nil {
			return true
		}
	}
	return false
}

// albRuleActionTypes lists the types of the actions, in the order the API
// lists them. An action without a type is left out.
func albRuleActionTypes(actions []*albRuleAction) []any {
	res := []any{}
	for _, a := range actions {
		if a != nil && strDeref(a.Type) != "" {
			res = append(res, *a.Type)
		}
	}
	return res
}

// albRuleRedirectsToHTTPS reports whether one of the actions redirects to
// HTTPS. A redirect that keeps the protocol of the request, ${protocol}, or
// names none does not count.
func albRuleRedirectsToHTTPS(actions []*albRuleAction) bool {
	for _, a := range actions {
		if a == nil || a.RedirectConfig == nil {
			continue
		}
		if strings.EqualFold(strDeref(a.RedirectConfig.Protocol), "HTTPS") {
			return true
		}
	}
	return false
}

// albRuleForwardServerGroupIDs lists the IDs of the server groups the forward
// actions name, in the order the API lists them and without repeats. Server
// groups of a mirror action are not included.
func albRuleForwardServerGroupIDs(actions []*albRuleAction) []string {
	res := []string{}
	for _, a := range actions {
		if a == nil || a.ForwardGroupConfig == nil {
			continue
		}
		for _, t := range a.ForwardGroupConfig.ServerGroupTuples {
			if t != nil {
				res = appendUnique(res, t.ServerGroupId)
			}
		}
	}
	return res
}

// albRuleTagsToMap flattens the tag list of a rule into a string map.
func albRuleTagsToMap(rule *albRule) map[string]any {
	out := map[string]any{}
	for _, t := range rule.Tags {
		if t == nil || t.Key == nil {
			continue
		}
		out[*t.Key] = strDeref(t.Value)
	}
	return out
}

// albRuleArgs builds the resource arguments for one rule returned by
// ListRules. A value the record leaves out stays null, and so do the fields
// derived from the actions when the rule carries none.
func albRuleArgs(region string, rule *albRule) map[string]*llx.RawData {
	actionTypes, redirectsToHTTPS := llx.NilData, llx.NilData
	if albRuleHasActions(rule.RuleActions) {
		actionTypes = llx.ArrayData(albRuleActionTypes(rule.RuleActions), types.String)
		redirectsToHTTPS = llx.BoolData(albRuleRedirectsToHTTPS(rule.RuleActions))
	}
	return map[string]*llx.RawData{
		"__id":             llx.StringData(region + "/" + strDeref(rule.RuleId)),
		"regionId":         llx.StringData(region),
		"ruleId":           llx.StringDataPtr(rule.RuleId),
		"name":             llx.StringDataPtr(rule.RuleName),
		"priority":         llx.IntDataPtr(rule.Priority),
		"status":           llx.StringDataPtr(rule.RuleStatus),
		"direction":        llx.StringDataPtr(rule.Direction),
		"tags":             llx.MapData(albRuleTagsToMap(rule), types.String),
		"actions":          llx.ArrayData(albRuleActionDicts(rule.RuleActions), types.Dict),
		"conditions":       llx.ArrayData(albRuleConditionDicts(rule.RuleConditions), types.Dict),
		"actionTypes":      actionTypes,
		"redirectsToHttps": redirectsToHTTPS,
	}
}

// rules lists the forwarding rules of every region. ListRules answers one
// direction per call, so each region is walked once per direction. A region
// that refuses the first walk is skipped, as regionSweep describes. The
// directions after the first have a sweep of their own: a region that rejects
// such a direction keeps the rules it already listed, and throttling or a
// fault still fails the list.
func (r *mqlAlicloudAlb) rules() ([]any, error) {
	conn := r.MqlRuntime.Connection.(*connection.AlicloudConnection)
	regions, err := conn.GetRegions()
	if err != nil {
		return nil, err
	}

	res := []any{}
	seen := map[string]struct{}{}
	sweeps := make([]*regionSweep, len(albRuleDirections))
	for i, direction := range albRuleDirections {
		sweeps[i] = newRegionSweep("ALB forwarding rule ("+direction+")", "alb:ListRules")
	}
	for _, region := range regions {
		for i, direction := range albRuleDirections {
			rules, err := albRulesInRegion(r.MqlRuntime, conn, region, direction)
			if err != nil {
				if err := sweeps[i].failed(region, err); err != nil {
					return nil, err
				}
				if i == 0 {
					// the region does not answer, so the other directions are
					// not asked for
					break
				}
				continue
			}
			sweeps[i].answered(region)
			for _, rule := range rules {
				if _, ok := seen[rule.__id]; ok {
					continue
				}
				seen[rule.__id] = struct{}{}
				res = append(res, rule)
			}
		}
	}
	return sweeps[0].result(res, &r.Rules)
}

// albRulesInRegion lists every forwarding rule of one direction in one region
// and maps each to an alicloud.alb.rule resource.
func albRulesInRegion(runtime *plugin.Runtime, conn *connection.AlicloudConnection, region, direction string) ([]*mqlAlicloudAlbRule, error) {
	client, err := conn.AlbClient(region)
	if err != nil {
		return nil, err
	}

	rules, err := modelStudioTokenList(func(token *string) ([]*albRule, *string, error) {
		resp, err := client.ListRules(&albclient.ListRulesRequest{
			Direction:  &direction,
			MaxResults: int32Ptr(lbPageSize),
			NextToken:  token,
		})
		if err != nil {
			return nil, nil, err
		}
		if resp == nil || resp.Body == nil {
			return nil, nil, nil
		}
		return resp.Body.Rules, resp.Body.NextToken, nil
	})
	if err != nil {
		return nil, err
	}

	res := make([]*mqlAlicloudAlbRule, 0, len(rules))
	for _, rule := range rules {
		if rule == nil || strDeref(rule.RuleId) == "" {
			continue
		}
		resource, err := CreateResource(runtime, "alicloud.alb.rule", albRuleArgs(region, rule))
		if err != nil {
			return nil, err
		}
		mqlRule := resource.(*mqlAlicloudAlbRule)
		mqlRule.cacheRegion = region
		mqlRule.cacheListenerID = strDeref(rule.ListenerId)
		mqlRule.cacheLoadBalancerID = strDeref(rule.LoadBalancerId)
		mqlRule.cacheForwardServerGroupIDs = albRuleForwardServerGroupIDs(rule.RuleActions)
		res = append(res, mqlRule)
	}
	return res, nil
}

func (r *mqlAlicloudAlbRule) id() (string, error) {
	return r.RegionId.Data + "/" + r.RuleId.Data, nil
}

// parentLoadBalancer picks the load balancer of the rule out of the account's
// load balancer listing, nil when the listing does not hold it.
func (r *mqlAlicloudAlbRule) parentLoadBalancer() (*mqlAlicloudAlbLoadBalancer, error) {
	if r.cacheLoadBalancerID == "" {
		return nil, nil
	}
	alb, err := albResource(r.MqlRuntime)
	if err != nil {
		return nil, err
	}
	loadBalancers := alb.GetLoadBalancers()
	if loadBalancers.Error != nil {
		return nil, loadBalancers.Error
	}
	return albLoadBalancerWithID(loadBalancers.Data, r.cacheRegion, r.cacheLoadBalancerID), nil
}

func (r *mqlAlicloudAlbRule) loadBalancer() (*mqlAlicloudAlbLoadBalancer, error) {
	lb, err := r.parentLoadBalancer()
	if err != nil {
		return nil, err
	}
	if lb == nil {
		r.LoadBalancer.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	return lb, nil
}

// listener picks the listener of the rule out of the listeners of its load
// balancer.
func (r *mqlAlicloudAlbRule) listener() (*mqlAlicloudAlbListener, error) {
	lb, err := r.parentLoadBalancer()
	if err != nil {
		return nil, err
	}
	if lb != nil && r.cacheListenerID != "" {
		listeners := lb.GetListeners()
		if listeners.Error != nil {
			return nil, listeners.Error
		}
		for _, entry := range listeners.Data {
			if listener, ok := entry.(*mqlAlicloudAlbListener); ok && listener.listenerId == r.cacheListenerID {
				return listener, nil
			}
		}
	}
	r.Listener.State = plugin.StateIsSet | plugin.StateIsNull
	return nil, nil
}

// albServerGroupsWithIDs picks the server groups of one region that have one
// of the given IDs, in the order the IDs are given. A server group the listing
// does not hold is left out.
func albServerGroupsWithIDs(serverGroups []any, region string, ids []string) []any {
	res := []any{}
	for _, id := range ids {
		for _, entry := range serverGroups {
			sg, ok := entry.(*mqlAlicloudAlbServerGroup)
			if ok && sg.region == region && sg.serverGroupId == id {
				res = append(res, sg)
				break
			}
		}
	}
	return res
}

// forwardServerGroups picks the server groups the forward actions name out of
// the account's list of them, which is read once for the scan.
func (r *mqlAlicloudAlbRule) forwardServerGroups() ([]any, error) {
	if len(r.cacheForwardServerGroupIDs) == 0 {
		return []any{}, nil
	}
	alb, err := albResource(r.MqlRuntime)
	if err != nil {
		return nil, err
	}
	serverGroups := alb.GetServerGroups()
	if serverGroups.Error != nil {
		return nil, serverGroups.Error
	}
	return albServerGroupsWithIDs(serverGroups.Data, r.cacheRegion, r.cacheForwardServerGroupIDs), nil
}

// albRulesOfListener picks the rules of one listener out of the account's
// rules.
func albRulesOfListener(rules []any, region, listenerID string) []any {
	res := []any{}
	for _, entry := range rules {
		rule, ok := entry.(*mqlAlicloudAlbRule)
		if ok && rule.cacheRegion == region && rule.cacheListenerID == listenerID {
			res = append(res, rule)
		}
	}
	return res
}

// rules picks the rules of the listener out of the account's rules, which are
// read once for the scan.
func (r *mqlAlicloudAlbListener) rules() ([]any, error) {
	alb, err := albResource(r.MqlRuntime)
	if err != nil {
		return nil, err
	}
	rules := alb.GetRules()
	if rules.Error != nil {
		return nil, rules.Error
	}
	return albRulesOfListener(rules.Data, r.region, r.listenerId), nil
}
