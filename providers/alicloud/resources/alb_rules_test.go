// Copyright Mondoo, Inc. 2024, 2027
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"encoding/json"
	"net/url"
	"testing"

	albclient "github.com/alibabacloud-go/alb-20200616/v2/client"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"go.mondoo.com/mql/llx"
)

// All records in this file are synthetic, in the shape of the SDK response
// models; no live account was available. The IDs, names and host names are
// placeholders.

// decodeAlbRule reads one Rules entry the way the SDK decodes a ListRules
// response body.
func decodeAlbRule(t *testing.T, raw string) *albRule {
	t.Helper()
	var body albclient.ListRulesResponseBody
	require.NoError(t, json.Unmarshal([]byte(`{"Rules":[`+raw+`]}`), &body))
	require.Len(t, body.Rules, 1)
	return body.Rules[0]
}

// decodeAlbRuleActions reads the actions of one rule.
func decodeAlbRuleActions(t *testing.T, raw string) []*albRuleAction {
	t.Helper()
	return decodeAlbRule(t, `{"RuleActions":`+raw+`}`).RuleActions
}

func TestAlbRuleArgs(t *testing.T) {
	// Synthetic: a mistyped struct tag or a swapped field fails here.
	t.Run("every mapped field", func(t *testing.T) {
		args := albRuleArgs("cn-hangzhou", decodeAlbRule(t, `{
			"RuleId": "rule-redirect",
			"RuleName": "to-https",
			"RuleStatus": "Available",
			"Direction": "Request",
			"Priority": 10,
			"ListenerId": "lsn-http",
			"LoadBalancerId": "alb-1",
			"Tags": [{"Key": "env", "Value": "prod"}, null, {"Key": "owner"}, {"Value": "no-key"}],
			"RuleConditions": [{"Type": "Path", "PathConfig": {"Values": ["/*"]}}],
			"RuleActions": [
				{"Type": "InsertHeader", "Order": 1, "InsertHeaderConfig": {"Key": "X-Example", "ValueType": "SystemDefined", "Value": "ClientSrcIp"}},
				null,
				{"Type": "Redirect", "Order": 2, "RedirectConfig": {"Protocol": "HTTPS", "Port": "443", "HttpCode": "301"}}]
		}`))

		assert.Equal(t, "cn-hangzhou/rule-redirect", args["__id"].Value)
		assert.Equal(t, "cn-hangzhou", args["regionId"].Value)
		assert.Equal(t, "rule-redirect", args["ruleId"].Value)
		assert.Equal(t, "to-https", args["name"].Value)
		assert.Equal(t, "Available", args["status"].Value)
		assert.Equal(t, "Request", args["direction"].Value)
		assert.Equal(t, int64(10), args["priority"].Value)
		assert.Equal(t, map[string]any{"env": "prod", "owner": ""}, args["tags"].Value)
		assert.Equal(t, []any{"InsertHeader", "Redirect"}, args["actionTypes"].Value)
		assert.Equal(t, true, args["redirectsToHttps"].Value)
		assert.Equal(t, []any{map[string]any{"type": "Path", "values": []any{"/*"}}}, args["conditions"].Value)
		assert.Equal(t, []any{
			map[string]any{"type": "InsertHeader", "order": int64(1), "key": "X-Example", "valueType": "SystemDefined", "value": "ClientSrcIp"},
			map[string]any{"type": "Redirect", "order": int64(2), "protocol": "HTTPS", "port": "443", "httpCode": "301"},
		}, args["actions"].Value)
	})

	// Synthetic: a rule that forwards has actions, so the predicate is false,
	// not null.
	t.Run("a rule that does not redirect", func(t *testing.T) {
		args := albRuleArgs("cn-hangzhou", decodeAlbRule(t, `{"RuleId": "rule-forward", "RuleActions": [
			{"Type": "ForwardGroup", "Order": 1, "ForwardGroupConfig": {"ServerGroupTuples": [{"ServerGroupId": "sgp-1"}]}}]}`))
		assert.Equal(t, false, args["redirectsToHttps"].Value)
		assert.Equal(t, []any{"ForwardGroup"}, args["actionTypes"].Value)
	})

	// Synthetic: a record with nothing but its ID, and one whose action list
	// holds only a null. What the API left out reads null, never an empty
	// string, zero or false; no target showed this.
	t.Run("absent values stay null", func(t *testing.T) {
		for _, raw := range []string{`{"RuleId": "rule-bare"}`, `{"RuleId": "rule-bare", "RuleActions": [null]}`} {
			args := albRuleArgs("cn-hangzhou", decodeAlbRule(t, raw))
			for _, field := range []string{"name", "status", "direction", "priority", "actionTypes", "redirectsToHttps"} {
				assert.Nil(t, args[field].Value, field)
			}
			assert.Equal(t, map[string]any{}, args["tags"].Value)
			assert.Equal(t, []any{}, args["actions"].Value)
			assert.Equal(t, []any{}, args["conditions"].Value)
		}
	})
}

func TestAlbRuleActionDicts(t *testing.T) {
	// Synthetic: one action of every configuration the SDK models, each with
	// every setting, plus null items in the lists.
	t.Run("the settings of every kind of action", func(t *testing.T) {
		actions := albRuleActionDicts(decodeAlbRuleActions(t, `[
			{"Type": "ForwardGroup", "Order": 1, "ForwardGroupConfig": {
				"ServerGroupStickySession": {"Enabled": true, "Timeout": 100},
				"ServerGroupTuples": [{"ServerGroupId": "sgp-1", "Weight": 80}, null, {"ServerGroupId": "sgp-2", "Weight": 0}]}},
			{"Type": "Redirect", "Order": 2, "RedirectConfig": {
				"Protocol": "HTTPS", "Host": "www.example.com", "Port": "443", "Path": "/new", "Query": "a=b", "HttpCode": "301"}},
			{"Type": "FixedResponse", "Order": 3, "FixedResponseConfig": {
				"HttpCode": "503", "ContentType": "text/plain", "Content": "example-response-text"}},
			{"Type": "Rewrite", "Order": 4, "RewriteConfig": {"Host": "internal.example.com", "Path": "/v2", "Query": "c=d"}},
			{"Type": "RemoveHeader", "Order": 5, "RemoveHeaderConfig": {"Key": "X-Removed"}},
			{"Type": "TrafficLimit", "Order": 6, "TrafficLimitConfig": {"QPS": 100, "PerIpQps": 10}},
			{"Type": "TrafficMirror", "Order": 7, "TrafficMirrorConfig": {"TargetType": "ForwardGroupMirror",
				"MirrorGroupConfig": {"ServerGroupTuples": [{"ServerGroupId": "sgp-mirror", "Weight": 100}]}}},
			{"Type": "Cors", "Order": 8, "CorsConfig": {
				"AllowOrigin": ["https://www.example.com"], "AllowMethods": ["GET", null, "POST"], "AllowHeaders": ["X-Example"],
				"ExposeHeaders": ["X-Shown"], "AllowCredentials": "on", "MaxAge": 600}}]`))

		assert.Equal(t, []any{
			map[string]any{
				"type": "ForwardGroup", "order": int64(1), "stickySessionEnabled": true, "stickySessionTimeoutSeconds": int64(100),
				"serverGroups": []any{
					map[string]any{"serverGroupId": "sgp-1", "weight": int64(80)},
					map[string]any{"serverGroupId": "sgp-2", "weight": int64(0)},
				},
			},
			map[string]any{
				"type": "Redirect", "order": int64(2), "protocol": "HTTPS", "host": "www.example.com", "port": "443",
				"path": "/new", "query": "a=b", "httpCode": "301",
			},
			// the content of a fixed response is left out
			map[string]any{"type": "FixedResponse", "order": int64(3), "httpCode": "503", "contentType": "text/plain"},
			map[string]any{"type": "Rewrite", "order": int64(4), "host": "internal.example.com", "path": "/v2", "query": "c=d"},
			map[string]any{"type": "RemoveHeader", "order": int64(5), "key": "X-Removed"},
			map[string]any{"type": "TrafficLimit", "order": int64(6), "qps": int64(100), "perIpQps": int64(10)},
			map[string]any{
				"type": "TrafficMirror", "order": int64(7), "targetType": "ForwardGroupMirror",
				"serverGroups": []any{map[string]any{"serverGroupId": "sgp-mirror", "weight": int64(100)}},
			},
			map[string]any{
				"type": "Cors", "order": int64(8), "allowOrigin": []any{"https://www.example.com"}, "allowMethods": []any{"GET", "POST"},
				"allowHeaders": []any{"X-Example"}, "exposeHeaders": []any{"X-Shown"}, "allowCredentials": "on", "maxAgeSeconds": int64(600),
			},
		}, actions)
	})

	// Synthetic: the value of an inserted header is shown only when its type
	// says it names a system variable or a request header. Text the user
	// wrote, and a value of a type this code does not know, stay out.
	t.Run("the value of an inserted header", func(t *testing.T) {
		value := func(valueType string) (any, bool) {
			action := `{"Type": "InsertHeader", "InsertHeaderConfig": {"Key": "X-Example", "Value": "example-header-text"`
			if valueType != "" {
				action += `, "ValueType": "` + valueType + `"`
			}
			dicts := albRuleActionDicts(decodeAlbRuleActions(t, `[`+action+`}}]`))
			require.Len(t, dicts, 1)
			item := dicts[0].(map[string]any)
			assert.Equal(t, "X-Example", item["key"])
			v, ok := item["value"]
			return v, ok
		}

		v, ok := value("SystemDefined")
		assert.True(t, ok)
		assert.Equal(t, "example-header-text", v)
		_, ok = value("ReferenceHeader")
		assert.True(t, ok)
		for _, valueType := range []string{"UserDefined", "SomethingNew", ""} {
			_, ok = value(valueType)
			assert.False(t, ok, valueType)
		}
	})

	// Synthetic: an API that sends an empty object for the configurations an
	// action does not use must not blank the settings of the one it does use;
	// no target showed this.
	t.Run("empty configurations set nothing", func(t *testing.T) {
		actions := albRuleActionDicts(decodeAlbRuleActions(t, `[{"Type": "Redirect", "Order": 1,
			"RedirectConfig": {"Protocol": "${protocol}", "Host": "www.example.com"},
			"RewriteConfig": {}, "FixedResponseConfig": {}, "InsertHeaderConfig": {}, "RemoveHeaderConfig": {},
			"TrafficLimitConfig": {}, "TrafficMirrorConfig": {}, "CorsConfig": {}}]`))
		assert.Equal(t, []any{
			map[string]any{"type": "Redirect", "order": int64(1), "protocol": "${protocol}", "host": "www.example.com"},
		}, actions)
	})

	// Synthetic: an action that carries two configurations with settings of
	// the same name. The first one read keeps its settings, so the result
	// does not depend on which the API filled in last; no target showed this.
	t.Run("a setting two configurations share is not overwritten", func(t *testing.T) {
		actions := albRuleActionDicts(decodeAlbRuleActions(t, `[{"Type": "Redirect",
			"RedirectConfig": {"Host": "www.example.com"},
			"RewriteConfig": {"Host": "internal.example.com", "Path": "/v2"}}]`))
		assert.Equal(t, []any{
			map[string]any{"type": "Redirect", "host": "www.example.com", "path": "/v2"},
		}, actions)
	})

	// Synthetic: no actions and a list of nulls.
	t.Run("none", func(t *testing.T) {
		assert.Equal(t, []any{}, albRuleActionDicts(nil))
		assert.Equal(t, []any{}, albRuleActionDicts(decodeAlbRuleActions(t, `[null]`)))
	})
}

func TestAlbRuleConditionDicts(t *testing.T) {
	decode := func(raw string) []*albRuleCondition {
		return decodeAlbRule(t, `{"RuleConditions":`+raw+`}`).RuleConditions
	}

	// Synthetic: one condition of every configuration the SDK models. The
	// values a header, cookie or query string condition compares with must not
	// appear anywhere in the result.
	t.Run("every kind of condition", func(t *testing.T) {
		conditions := albRuleConditionDicts(decode(`[
			{"Type": "Host", "HostConfig": {"Values": ["www.example.com", null, "*.example.org"]}},
			{"Type": "Path", "PathConfig": {"Values": ["/api/*"]}},
			{"Type": "Method", "MethodConfig": {"Values": ["GET", "HEAD"]}},
			{"Type": "SourceIp", "SourceIpConfig": {"Values": ["192.0.2.0/24"]}},
			{"Type": "ResponseStatusCode", "ResponseStatusCodeConfig": {"Values": ["500"]}},
			null,
			{"Type": "Header", "HeaderConfig": {"Key": "X-Example", "Values": ["example-header-text"]}},
			{"Type": "ResponseHeader", "ResponseHeaderConfig": {"Key": "X-Answer", "Values": ["example-header-text"]}},
			{"Type": "Cookie", "CookieConfig": {"Values": [{"Key": "session", "Value": "example-cookie-text"}, null, {"Value": "no-key"}, {"Key": "theme"}]}},
			{"Type": "QueryString", "QueryStringConfig": {"Values": [{"Key": "page", "Value": "example-query-text"}]}}]`))

		assert.Equal(t, []any{
			map[string]any{"type": "Host", "values": []any{"www.example.com", "*.example.org"}},
			map[string]any{"type": "Path", "values": []any{"/api/*"}},
			map[string]any{"type": "Method", "values": []any{"GET", "HEAD"}},
			map[string]any{"type": "SourceIp", "values": []any{"192.0.2.0/24"}},
			map[string]any{"type": "ResponseStatusCode", "values": []any{"500"}},
			map[string]any{"type": "Header", "key": "X-Example"},
			map[string]any{"type": "ResponseHeader", "key": "X-Answer"},
			map[string]any{"type": "Cookie", "keys": []any{"session", "theme"}},
			map[string]any{"type": "QueryString", "keys": []any{"page"}},
		}, conditions)
	})

	// Synthetic: an empty configuration next to the one in use, and a
	// condition with nothing but its type; no target showed this.
	t.Run("empty configurations set nothing", func(t *testing.T) {
		conditions := albRuleConditionDicts(decode(`[
			{"Type": "Path", "HostConfig": {"Values": []}, "PathConfig": {"Values": ["/*"]}, "HeaderConfig": {}, "CookieConfig": {}},
			{"Type": "Host"}]`))
		assert.Equal(t, []any{
			map[string]any{"type": "Path", "values": []any{"/*"}},
			map[string]any{"type": "Host"},
		}, conditions)
	})

	// Synthetic: no conditions.
	t.Run("none", func(t *testing.T) {
		assert.Equal(t, []any{}, albRuleConditionDicts(nil))
	})
}

func TestAlbRuleRedirectsToHTTPS(t *testing.T) {
	redirects := func(actions string) bool {
		return albRuleRedirectsToHTTPS(decodeAlbRuleActions(t, actions))
	}

	// Synthetic: the redirect is the second action, behind a null.
	assert.True(t, redirects(`[{"Type": "InsertHeader", "InsertHeaderConfig": {"Key": "X-Example"}}, null,
		{"Type": "Redirect", "RedirectConfig": {"Protocol": "HTTPS", "HttpCode": "301"}}]`))
	// Synthetic: the protocol in another letter case; no target showed this.
	assert.True(t, redirects(`[{"Type": "Redirect", "RedirectConfig": {"Protocol": "https"}}]`))
	// Synthetic: a redirect that keeps the protocol of the request sends an
	// HTTP request to HTTP.
	assert.False(t, redirects(`[{"Type": "Redirect", "RedirectConfig": {"Protocol": "${protocol}", "Host": "www.example.com"}}]`))
	// Synthetic: a redirect to HTTP, one that names no protocol, and one
	// without a configuration.
	assert.False(t, redirects(`[{"Type": "Redirect", "RedirectConfig": {"Protocol": "HTTP"}}]`))
	assert.False(t, redirects(`[{"Type": "Redirect", "RedirectConfig": {"Host": "www.example.com"}}]`))
	assert.False(t, redirects(`[{"Type": "Redirect"}]`))
	// Synthetic: a rewrite to a host named like the protocol is not a redirect.
	assert.False(t, redirects(`[{"Type": "Rewrite", "RewriteConfig": {"Host": "HTTPS"}}]`))
	assert.False(t, redirects(`[]`))
}

func TestAlbRuleForwardServerGroupIDs(t *testing.T) {
	// Synthetic: two forward actions that share a server group, a tuple
	// without an ID and a mirror action, whose server group is not forwarded
	// to.
	ids := albRuleForwardServerGroupIDs(decodeAlbRuleActions(t, `[
		{"Type": "ForwardGroup", "ForwardGroupConfig": {"ServerGroupTuples": [{"ServerGroupId": "sgp-b"}, null, {"Weight": 5}, {"ServerGroupId": "sgp-a"}]}},
		null,
		{"Type": "TrafficMirror", "TrafficMirrorConfig": {"MirrorGroupConfig": {"ServerGroupTuples": [{"ServerGroupId": "sgp-mirror"}]}}},
		{"Type": "ForwardGroup", "ForwardGroupConfig": {"ServerGroupTuples": [{"ServerGroupId": "sgp-b"}, {"ServerGroupId": "sgp-c"}]}}]`))
	assert.Equal(t, []string{"sgp-b", "sgp-a", "sgp-c"}, ids)

	// Synthetic: a rule that only redirects forwards to nothing.
	assert.Empty(t, albRuleForwardServerGroupIDs(decodeAlbRuleActions(t, `[{"Type": "Redirect", "RedirectConfig": {"Protocol": "HTTPS"}}]`)))
}

func TestAlbServerGroupsWithIDs(t *testing.T) {
	sg := func(region, id string) *mqlAlicloudAlbServerGroup {
		res := &mqlAlicloudAlbServerGroup{}
		res.region = region
		res.serverGroupId = id
		return res
	}
	// Synthetic: a server group with the same ID in another region and one the
	// rule does not name must stay out, and an ID the listing does not hold is
	// left out.
	a, b := sg("cn-hangzhou", "sgp-a"), sg("cn-hangzhou", "sgp-b")
	groups := []any{a, sg("cn-beijing", "sgp-b"), sg("cn-hangzhou", "sgp-c"), b}

	assert.Equal(t, []any{b, a}, albServerGroupsWithIDs(groups, "cn-hangzhou", []string{"sgp-b", "sgp-gone", "sgp-a"}))
	assert.Empty(t, albServerGroupsWithIDs(groups, "cn-shanghai", []string{"sgp-a"}))
	assert.Empty(t, albServerGroupsWithIDs(groups, "cn-hangzhou", nil))
}

func TestAlbRulesOfListener(t *testing.T) {
	rule := func(region, listenerID string) *mqlAlicloudAlbRule {
		res := &mqlAlicloudAlbRule{}
		res.cacheRegion = region
		res.cacheListenerID = listenerID
		return res
	}
	// Synthetic: the same listener ID in another region is another listener.
	first, second := rule("cn-hangzhou", "lsn-1"), rule("cn-hangzhou", "lsn-1")
	rules := []any{first, rule("cn-beijing", "lsn-1"), rule("cn-hangzhou", "lsn-2"), second}

	assert.Equal(t, []any{first, second}, albRulesOfListener(rules, "cn-hangzhou", "lsn-1"))
	assert.Equal(t, []any{}, albRulesOfListener(rules, "cn-hangzhou", "lsn-none"))
}

// albRuleKeys names the rules of a list by region, direction and ID.
func albRuleKeys(rules []any) []string {
	keys := []string{}
	for _, entry := range rules {
		rule := entry.(*mqlAlicloudAlbRule)
		keys = append(keys, rule.cacheRegion+"/"+rule.Direction.Data+"/"+rule.RuleId.Data)
	}
	return keys
}

func TestAlbRulesAcrossRegions(t *testing.T) {
	// Synthetic: two pages of request rules and one response rule in one
	// region, and a rule with the same ID in another region.
	t.Run("walks every page of both directions in every region", func(t *testing.T) {
		var asked []string
		beijing := albRegion(t, func(action string, params url.Values) (int, string) {
			require.Equal(t, "ListRules", action)
			require.Equal(t, "100", params.Get("MaxResults"))
			asked = append(asked, params.Get("Direction")+"/"+params.Get("NextToken"))
			switch params.Get("Direction") + "/" + params.Get("NextToken") {
			case "Request/":
				return 200, `{"NextToken":"second","Rules":[
					{"RuleId":"rule-1","RuleName":"first","Direction":"Request","ListenerId":"lsn-1","LoadBalancerId":"alb-1",
					 "RuleActions":[{"Type":"ForwardGroup","ForwardGroupConfig":{"ServerGroupTuples":[{"ServerGroupId":"sgp-1"}]}}]},
					null,{"RuleName":"no-id"}]}`
			case "Request/second":
				return 200, `{"Rules":[{"RuleId":"rule-2","Direction":"Request"}]}`
			case "Response/":
				return 200, `{"Rules":[{"RuleId":"rule-3","Direction":"Response"}]}`
			}
			return rdsFailure(400, "InvalidParameter")
		})
		shanghai := albRegion(t, func(_ string, params url.Values) (int, string) {
			if params.Get("Direction") == "Request" {
				return 200, `{"Rules":[{"RuleId":"rule-1","Direction":"Request"}]}`
			}
			return 200, `{"Rules":[]}`
		})

		v := testAlb(map[string]*albclient.Client{"cn-beijing": beijing, "cn-shanghai": shanghai}).GetRules()
		require.NoError(t, v.Error)
		assert.Equal(t, []string{"Request/", "Request/second", "Response/"}, asked)
		// the same rule ID in two regions is two rules
		assert.Equal(t, []string{
			"cn-beijing/Request/rule-1", "cn-beijing/Request/rule-2", "cn-beijing/Response/rule-3", "cn-shanghai/Request/rule-1",
		}, albRuleKeys(v.Data))

		first := v.Data[0].(*mqlAlicloudAlbRule)
		assert.Equal(t, "first", first.Name.Data)
		assert.Equal(t, "lsn-1", first.cacheListenerID)
		assert.Equal(t, "alb-1", first.cacheLoadBalancerID)
		assert.Equal(t, []string{"sgp-1"}, first.cacheForwardServerGroupIDs)
		assert.Empty(t, v.Data[1].(*mqlAlicloudAlbRule).cacheListenerID)
	})

	// Synthetic: an API that ignores the direction it is asked for answers
	// both walks with the same rules. Each is listed once; no target showed
	// this.
	t.Run("a rule both walks return is listed once", func(t *testing.T) {
		client := albRegion(t, func(string, url.Values) (int, string) {
			return 200, `{"Rules":[{"RuleId":"rule-1","Direction":"Request"},{"RuleId":"rule-2","Direction":"Response"}]}`
		})
		v := testAlb(map[string]*albclient.Client{"cn-beijing": client}).GetRules()
		require.NoError(t, v.Error)
		assert.Equal(t, []string{"cn-beijing/Request/rule-1", "cn-beijing/Response/rule-2"}, albRuleKeys(v.Data))
	})

	// Synthetic: a region that refuses the first walk is not asked again for
	// the other direction, and the other region is kept.
	t.Run("a refused region is skipped", func(t *testing.T) {
		calls := 0
		refused := albRegion(t, func(string, url.Values) (int, string) {
			calls++
			return rdsFailure(403, "NoPermission")
		})
		answered := albRegion(t, func(_ string, params url.Values) (int, string) {
			if params.Get("Direction") == "Request" {
				return 200, `{"Rules":[{"RuleId":"rule-1","Direction":"Request"}]}`
			}
			return 200, `{}`
		})
		v := testAlb(map[string]*albclient.Client{"cn-beijing": refused, "cn-shanghai": answered}).GetRules()
		require.NoError(t, v.Error)
		assert.Equal(t, []string{"cn-shanghai/Request/rule-1"}, albRuleKeys(v.Data))
		assert.Equal(t, 1, calls)
	})

	// Synthetic: a region that rejects the response direction keeps the
	// request rules it listed; no target showed this.
	t.Run("a rejected response direction keeps the request rules", func(t *testing.T) {
		client := albRegion(t, func(_ string, params url.Values) (int, string) {
			if params.Get("Direction") == "Request" {
				return 200, `{"Rules":[{"RuleId":"rule-1","Direction":"Request"}]}`
			}
			return rdsFailure(400, "InvalidParameter")
		})
		v := testAlb(map[string]*albclient.Client{"cn-beijing": client}).GetRules()
		require.NoError(t, v.Error)
		assert.Equal(t, []string{"cn-beijing/Request/rule-1"}, albRuleKeys(v.Data))
	})

	// Synthetic: a fault while the response direction is read fails the list,
	// since the rules would otherwise come out short without a word.
	t.Run("a fault in the response direction fails the list", func(t *testing.T) {
		client := albRegion(t, func(_ string, params url.Values) (int, string) {
			if params.Get("Direction") == "Request" {
				return 200, `{"Rules":[{"RuleId":"rule-1","Direction":"Request"}]}`
			}
			return rdsFailure(503, "ServiceUnavailable")
		})
		v := testAlb(map[string]*albclient.Client{"cn-beijing": client}).GetRules()
		require.Error(t, v.Error)
	})

	// Synthetic: half a list must not be reported as the list.
	t.Run("a failed second page fails the list", func(t *testing.T) {
		beijing := albRegion(t, func(_ string, params url.Values) (int, string) {
			if params.Get("NextToken") == "" {
				return 200, `{"NextToken":"second","Rules":[{"RuleId":"rule-1"}]}`
			}
			return rdsFailure(403, "NoPermission")
		})
		answered := albRegion(t, func(string, url.Values) (int, string) { return 200, `{"Rules":[{"RuleId":"rule-2"}]}` })
		v := testAlb(map[string]*albclient.Client{"cn-beijing": beijing, "cn-shanghai": answered}).GetRules()
		require.Error(t, v.Error)
	})

	// Synthetic: with structured errors on, rules that no region lets the
	// credential read are an error, never an account without rules.
	t.Run("refused everywhere is an error", func(t *testing.T) {
		enableStructuredErrors(t)
		v := testAlb(map[string]*albclient.Client{"cn-beijing": albRegion(t, albRefused)}).GetRules()
		require.ErrorIs(t, v.Error, llx.ErrForbidden)
	})
}

func TestAlbRuleReferences(t *testing.T) {
	// answers serves the rules of one region, two load balancers with their
	// listeners, and three server groups.
	answers := func(t *testing.T, calls map[string]int) func(string, url.Values) (int, string) {
		return func(action string, params url.Values) (int, string) {
			calls[action]++
			switch action {
			case "ListRules":
				if params.Get("Direction") != "Request" {
					return 200, `{"Rules":[]}`
				}
				return 200, `{"Rules":[
					{"RuleId":"rule-forward","ListenerId":"lsn-https","LoadBalancerId":"alb-1","RuleActions":[
						{"Type":"ForwardGroup","ForwardGroupConfig":{"ServerGroupTuples":[{"ServerGroupId":"sgp-b"},{"ServerGroupId":"sgp-gone"},{"ServerGroupId":"sgp-a"}]}}]},
					{"RuleId":"rule-redirect","ListenerId":"lsn-http","LoadBalancerId":"alb-1","RuleActions":[
						{"Type":"Redirect","RedirectConfig":{"Protocol":"HTTPS"}}]},
					{"RuleId":"rule-far","ListenerId":"lsn-far","LoadBalancerId":"alb-gone"},
					{"RuleId":"rule-removed","ListenerId":"lsn-removed","LoadBalancerId":"alb-2"},
					{"RuleId":"rule-bare"}]}`
			case "ListLoadBalancers":
				return 200, `{"LoadBalancers":[{"LoadBalancerId":"alb-1"},{"LoadBalancerId":"alb-2"}]}`
			case "ListListeners":
				if params.Get("LoadBalancerIds.1") == "alb-1" {
					return 200, `{"Listeners":[{"ListenerId":"lsn-http","LoadBalancerId":"alb-1"},{"ListenerId":"lsn-https","LoadBalancerId":"alb-1"}]}`
				}
				return 200, `{"Listeners":[{"ListenerId":"lsn-quic","LoadBalancerId":"alb-2"}]}`
			case "ListServerGroups":
				return 200, `{"ServerGroups":[{"ServerGroupId":"sgp-a"},{"ServerGroupId":"sgp-b"},{"ServerGroupId":"sgp-c"}]}`
			}
			return rdsFailure(400, "InvalidParameter")
		}
	}
	// rules lists the rules of the region by ID.
	rules := func(t *testing.T, alb *mqlAlicloudAlb) map[string]*mqlAlicloudAlbRule {
		v := alb.GetRules()
		require.NoError(t, v.Error)
		res := map[string]*mqlAlicloudAlbRule{}
		for _, entry := range v.Data {
			rule := entry.(*mqlAlicloudAlbRule)
			res[rule.RuleId.Data] = rule
		}
		return res
	}

	// Synthetic: a rule on a listed listener, one whose load balancer the
	// listing does not hold, one whose listener the load balancer no longer
	// has, and one that names neither.
	t.Run("listener and load balancer", func(t *testing.T) {
		calls := map[string]int{}
		byID := rules(t, testAlb(map[string]*albclient.Client{"cn-beijing": albRegion(t, answers(t, calls))}))

		listener := byID["rule-forward"].GetListener()
		require.NoError(t, listener.Error)
		require.False(t, listener.IsNull())
		assert.Equal(t, "lsn-https", listener.Data.listenerId)
		lb := byID["rule-forward"].GetLoadBalancer()
		require.NoError(t, lb.Error)
		require.False(t, lb.IsNull())
		assert.Equal(t, "alb-1", lb.Data.loadBalancerId)
		assert.Same(t, lb.Data, listener.Data.parentLoadBalancer)

		for _, id := range []string{"rule-far", "rule-bare"} {
			listener := byID[id].GetListener()
			require.NoError(t, listener.Error, id)
			assert.True(t, listener.IsNull(), id)
			lb := byID[id].GetLoadBalancer()
			require.NoError(t, lb.Error, id)
			assert.True(t, lb.IsNull(), id)
		}

		// the load balancer is listed, the listener is not among its listeners
		listener = byID["rule-removed"].GetListener()
		require.NoError(t, listener.Error)
		assert.True(t, listener.IsNull())
		lb = byID["rule-removed"].GetLoadBalancer()
		require.NoError(t, lb.Error)
		assert.Equal(t, "alb-2", lb.Data.loadBalancerId)

		// the load balancers are listed once for all rules
		assert.Equal(t, 1, calls["ListLoadBalancers"])
	})

	// Synthetic: the forward action names a server group the listing does not
	// hold, and the redirect rule forwards to none, which costs no call.
	t.Run("forward server groups", func(t *testing.T) {
		calls := map[string]int{}
		byID := rules(t, testAlb(map[string]*albclient.Client{"cn-beijing": albRegion(t, answers(t, calls))}))

		none := byID["rule-redirect"].GetForwardServerGroups()
		require.NoError(t, none.Error)
		assert.Equal(t, []any{}, none.Data)
		assert.Zero(t, calls["ListServerGroups"])

		groups := byID["rule-forward"].GetForwardServerGroups()
		require.NoError(t, groups.Error)
		ids := []string{}
		for _, entry := range groups.Data {
			ids = append(ids, entry.(*mqlAlicloudAlbServerGroup).serverGroupId)
		}
		assert.Equal(t, []string{"sgp-b", "sgp-a"}, ids)
	})

	// Synthetic: the rules of a listener come out of the one listing of the
	// account's rules.
	t.Run("rules of a listener", func(t *testing.T) {
		calls := map[string]int{}
		alb := testAlb(map[string]*albclient.Client{"cn-beijing": albRegion(t, answers(t, calls))})

		v := testAlbListener(alb.MqlRuntime, "cn-beijing", "lsn-http").GetRules()
		require.NoError(t, v.Error)
		require.Len(t, v.Data, 1)
		rule := v.Data[0].(*mqlAlicloudAlbRule)
		assert.Equal(t, "rule-redirect", rule.RuleId.Data)
		assert.True(t, rule.RedirectsToHttps.Data)

		v = testAlbListener(alb.MqlRuntime, "cn-beijing", "lsn-quic").GetRules()
		require.NoError(t, v.Error)
		assert.Equal(t, []any{}, v.Data)
		assert.Equal(t, 2, calls["ListRules"])
	})

	// Synthetic: listings that may not be read are an error on the reference,
	// never a rule without a listener or without server groups.
	t.Run("a refused listing is an error", func(t *testing.T) {
		enableStructuredErrors(t)
		alb := testAlb(map[string]*albclient.Client{"cn-beijing": albRegion(t, func(action string, params url.Values) (int, string) {
			if action == "ListRules" {
				return answers(t, map[string]int{})(action, params)
			}
			return rdsFailure(403, "NoPermission")
		})})
		rule := rules(t, alb)["rule-forward"]
		require.ErrorIs(t, rule.GetListener().Error, llx.ErrForbidden)
		require.ErrorIs(t, rule.GetLoadBalancer().Error, llx.ErrForbidden)
		require.ErrorIs(t, rule.GetForwardServerGroups().Error, llx.ErrForbidden)

		refused := testAlb(map[string]*albclient.Client{"cn-beijing": albRegion(t, albRefused)})
		require.ErrorIs(t, testAlbListener(refused.MqlRuntime, "cn-beijing", "lsn-http").GetRules().Error, llx.ErrForbidden)
	})
}
