// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"context"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"sync"

	"github.com/aws/aws-sdk-go-v2/aws/arn"
	"github.com/aws/aws-sdk-go-v2/service/wafv2"
	waftypes "github.com/aws/aws-sdk-go-v2/service/wafv2/types"
	"github.com/google/uuid"
	"github.com/rs/zerolog/log"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers-sdk/v1/util/convert"
	"go.mondoo.com/mql/providers/aws/connection"
	"go.mondoo.com/mql/types"
)

const (
	wafScopeCloudfront = "CLOUDFRONT"
	wafScopeRegional   = "REGIONAL"

	// WAF keeps every CLOUDFRONT-scoped resource in us-east-1, whatever regions
	// the distribution serves from.
	wafCloudfrontRegion = "us-east-1"
)

// wafScopesFor returns the scopes to list for. An explicit scope lists only
// itself; no scope lists both, because CloudFront and regional web ACLs are
// separate estates and neither on its own describes an account's WAF posture.
func wafScopesFor(scope string) []string {
	switch scope {
	case wafScopeCloudfront, wafScopeRegional:
		return []string{scope}
	default:
		return []string{wafScopeCloudfront, wafScopeRegional}
	}
}

// wafRegionsFor returns the regions a scope has to be queried in. CLOUDFRONT
// lives in one region; REGIONAL is per-region, so it takes the connection's
// whole region list - querying only the default region reported an empty WAF
// estate for every account whose ACLs live anywhere else.
func wafRegionsFor(conn *connection.AwsConnection, scope string) ([]string, error) {
	if scope == wafScopeCloudfront {
		return []string{wafCloudfrontRegion}, nil
	}
	return conn.Regions()
}

// id includes the scope: aws.waf is parameterized on it, so a constant key made
// aws.waf(scope: "REGIONAL") return the cached CLOUDFRONT instance (or vice
// versa) whenever both were queried in one scan.
func (a *mqlAwsWaf) id() (string, error) {
	return "aws.waf/" + a.Scope.Data, nil
}

// wafTagsForArn lists the tags on a WAF resource in the region that holds it.
// A missing wafv2:ListTagsForResource permission is reported as
// errTagsUnreadable, which each caller turns into a null tags field rather than
// an empty one.
func wafTagsForArn(runtime *plugin.Runtime, region, arn string) (map[string]any, error) {
	conn := runtime.Connection.(*connection.AwsConnection)
	svc := conn.Wafv2(region)
	ctx := context.Background()

	tags := map[string]any{}
	var nextMarker *string
	for {
		resp, err := svc.ListTagsForResource(ctx, &wafv2.ListTagsForResourceInput{
			ResourceARN: &arn,
			NextMarker:  nextMarker,
		})
		if err != nil {
			if Is400AccessDeniedError(err) {
				return nil, errTagsUnreadable
			}
			return nil, err
		}
		if resp.TagInfoForResource != nil {
			for _, t := range resp.TagInfoForResource.TagList {
				if t.Key != nil {
					tags[*t.Key] = convert.ToValue(t.Value)
				}
			}
		}
		// WAFv2 signals the end of pagination with an empty-but-non-nil
		// NextMarker. Passing that empty string back to ListTagsForResource
		// fails validation ("Member must have length greater than or equal to
		// 1"), so treat empty the same as nil.
		if resp.NextMarker == nil || *resp.NextMarker == "" {
			break
		}
		nextMarker = resp.NextMarker
	}
	return tags, nil
}

func (a *mqlAwsWafAcl) tags() (map[string]any, error) {
	tags, err := wafTagsForArn(a.MqlRuntime, a.Region.Data, a.Arn.Data)
	return tagsOrUnreadable(&a.Tags, tags, err)
}

func (a *mqlAwsWafRulegroup) tags() (map[string]any, error) {
	tags, err := wafTagsForArn(a.MqlRuntime, a.Region.Data, a.Arn.Data)
	return tagsOrUnreadable(&a.Tags, tags, err)
}

func (a *mqlAwsWafIpset) tags() (map[string]any, error) {
	tags, err := wafTagsForArn(a.MqlRuntime, a.Region.Data, a.Arn.Data)
	return tagsOrUnreadable(&a.Tags, tags, err)
}

func (a *mqlAwsWafRegexPatternSet) tags() (map[string]any, error) {
	tags, err := wafTagsForArn(a.MqlRuntime, a.Region.Data, a.Arn.Data)
	return tagsOrUnreadable(&a.Tags, tags, err)
}

func (a *mqlAwsWafAcl) id() (string, error) {
	return a.Arn.Data, nil
}

type mqlAwsWafAclInternal struct {
	fetched                  bool
	cachedManagedByFwManager bool
	cachedRules              []waftypes.Rule
	cachedACL                *waftypes.WebACL
	lock                     sync.Mutex
}

func (a *mqlAwsWafAcl) fetchACLDetails() error {
	if a.fetched {
		return nil
	}
	a.lock.Lock()
	defer a.lock.Unlock()
	if a.fetched {
		return nil
	}

	conn := a.MqlRuntime.Connection.(*connection.AwsConnection)
	svc := conn.Wafv2(a.Region.Data)
	ctx := context.Background()

	resp, err := svc.GetWebACL(ctx, &wafv2.GetWebACLInput{
		Id:    &a.Id.Data,
		Name:  &a.Name.Data,
		Scope: waftypes.Scope(a.Scope.Data),
	})
	if err != nil {
		return err
	}
	if resp.WebACL == nil {
		return errors.New("GetWebACL returned no web acl for " + a.Name.Data)
	}
	a.cachedManagedByFwManager = resp.WebACL.ManagedByFirewallManager
	a.cachedRules = resp.WebACL.Rules
	a.cachedACL = resp.WebACL
	a.fetched = true
	return nil
}

func (a *mqlAwsWafAcl) managedByFirewallManager() (bool, error) {
	if err := a.fetchACLDetails(); err != nil {
		return false, err
	}
	return a.cachedManagedByFwManager, nil
}

func (a *mqlAwsWafAcl) defaultAction() (string, error) {
	if err := a.fetchACLDetails(); err != nil {
		return "", err
	}
	action := ""
	if a.cachedACL != nil && a.cachedACL.DefaultAction != nil {
		if a.cachedACL.DefaultAction.Allow != nil {
			action = "allow"
		} else if a.cachedACL.DefaultAction.Block != nil {
			action = "block"
		}
	}
	return action, nil
}

func (a *mqlAwsWafAcl) visibilityConfig() (any, error) {
	if err := a.fetchACLDetails(); err != nil {
		return nil, err
	}
	if a.cachedACL == nil {
		return nil, nil
	}
	return wafVisibilityConfigToDict(a.cachedACL.VisibilityConfig), nil
}

func (a *mqlAwsWafAcl) visibility() (*mqlAwsWafVisibilityConfig, error) {
	if err := a.fetchACLDetails(); err != nil {
		return nil, err
	}
	if a.cachedACL == nil {
		a.Visibility.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	return newMqlWafVisibilityConfig(a.MqlRuntime, a.Arn.Data, a.cachedACL.VisibilityConfig)
}

func (a *mqlAwsWafAcl) capacity() (int64, error) {
	if err := a.fetchACLDetails(); err != nil {
		return 0, err
	}
	if a.cachedACL == nil {
		return 0, nil
	}
	return a.cachedACL.Capacity, nil
}

func (a *mqlAwsWafAcl) tokenDomains() ([]any, error) {
	if err := a.fetchACLDetails(); err != nil {
		return nil, err
	}
	if a.cachedACL == nil {
		return nil, nil
	}
	return convert.SliceAnyToInterface(a.cachedACL.TokenDomains), nil
}

func (a *mqlAwsWafAcl) analyticsMode() (string, error) {
	if err := a.fetchACLDetails(); err != nil {
		return "", err
	}
	if a.cachedACL == nil || a.cachedACL.AnalyticsConfig == nil || a.cachedACL.AnalyticsConfig.Mode == "" {
		a.AnalyticsMode.State = plugin.StateIsNull | plugin.StateIsSet
		return "", nil
	}
	return string(a.cachedACL.AnalyticsConfig.Mode), nil
}

func (a *mqlAwsWafAcl) labelNamespace() (string, error) {
	if err := a.fetchACLDetails(); err != nil {
		return "", err
	}
	if a.cachedACL == nil {
		return "", nil
	}
	return convert.ToValue(a.cachedACL.LabelNamespace), nil
}

// newMqlWafVisibilityConfig builds the visibility settings shared by a web ACL
// and every rule inside it. A nil VisibilityConfig means the ACL or rule
// reports no visibility settings, which reads the same way as having them off:
// nothing is emitted and nothing is sampled.
func newMqlWafVisibilityConfig(runtime *plugin.Runtime, ownerID string, vc *waftypes.VisibilityConfig) (*mqlAwsWafVisibilityConfig, error) {
	metricsEnabled := false
	sampledRequests := false
	metricName := ""
	if vc != nil {
		metricsEnabled = vc.CloudWatchMetricsEnabled
		sampledRequests = vc.SampledRequestsEnabled
		metricName = convert.ToValue(vc.MetricName)
	}
	res, err := CreateResource(runtime, "aws.waf.visibilityConfig", map[string]*llx.RawData{
		"__id":                     llx.StringData(ownerID + "/visibilityConfig"),
		"cloudWatchMetricsEnabled": llx.BoolData(metricsEnabled),
		"sampledRequestsEnabled":   llx.BoolData(sampledRequests),
		"metricName":               llx.StringData(metricName),
	})
	if err != nil {
		return nil, err
	}
	return res.(*mqlAwsWafVisibilityConfig), nil
}

func wafVisibilityConfigToDict(vc *waftypes.VisibilityConfig) map[string]any {
	if vc == nil {
		return nil
	}
	return map[string]any{
		"cloudWatchMetricsEnabled": vc.CloudWatchMetricsEnabled,
		"sampledRequestsEnabled":   vc.SampledRequestsEnabled,
		"metricName":               convert.ToValue(vc.MetricName),
	}
}

func wafLoggingFilterToDict(lf *waftypes.LoggingFilter) map[string]any {
	if lf == nil {
		return nil
	}
	filters := []any{}
	for _, f := range lf.Filters {
		conditions := []any{}
		for _, c := range f.Conditions {
			cond := map[string]any{}
			if c.ActionCondition != nil {
				cond["actionCondition"] = string(c.ActionCondition.Action)
			}
			if c.LabelNameCondition != nil {
				cond["labelNameCondition"] = convert.ToValue(c.LabelNameCondition.LabelName)
			}
			conditions = append(conditions, cond)
		}
		filters = append(filters, map[string]any{
			"behavior":    string(f.Behavior),
			"requirement": string(f.Requirement),
			"conditions":  conditions,
		})
	}
	return map[string]any{
		"defaultBehavior": string(lf.DefaultBehavior),
		"filters":         filters,
	}
}

func wafRuleLabelsToInterface(labels []waftypes.Label) []any {
	res := []any{}
	for _, l := range labels {
		res = append(res, convert.ToValue(l.Name))
	}
	return res
}

func wafOverrideActionString(oa *waftypes.OverrideAction) string {
	if oa == nil {
		return ""
	}
	if oa.Count != nil {
		return "count"
	}
	if oa.None != nil {
		return "none"
	}
	return ""
}

func (a *mqlAwsWafRule) id() (string, error) {
	return a.Id.Data, nil
}

func (a *mqlAwsWafRuleStatement) id() (string, error) {
	return a.Id.Data, nil
}

func (a *mqlAwsWafRulegroup) id() (string, error) {
	return a.Arn.Data, nil
}

func (a *mqlAwsWafIpset) id() (string, error) {
	return a.Arn.Data, nil
}

type mqlAwsWafIpsetInternal struct {
	fetched         bool
	cachedAddrType  string
	cachedAddresses []any
	lock            sync.Mutex
}

func (a *mqlAwsWafIpset) fetchIPSet() error {
	if a.fetched {
		return nil
	}
	a.lock.Lock()
	defer a.lock.Unlock()
	if a.fetched {
		return nil
	}

	conn := a.MqlRuntime.Connection.(*connection.AwsConnection)
	svc := conn.Wafv2(a.Region.Data)
	ctx := context.Background()

	resp, err := svc.GetIPSet(ctx, &wafv2.GetIPSetInput{
		Id:    &a.Id.Data,
		Name:  &a.Name.Data,
		Scope: waftypes.Scope(a.Scope.Data),
	})
	if err != nil {
		return err
	}
	if resp.IPSet == nil {
		return errors.New("GetIPSet returned no ip set for " + a.Name.Data)
	}
	a.cachedAddrType = string(resp.IPSet.IPAddressVersion)
	a.cachedAddresses = convert.SliceAnyToInterface(resp.IPSet.Addresses)
	a.fetched = true
	return nil
}

func (a *mqlAwsWafIpset) addressType() (string, error) {
	if err := a.fetchIPSet(); err != nil {
		return "", err
	}
	return a.cachedAddrType, nil
}

func (a *mqlAwsWafIpset) addresses() (any, error) {
	if err := a.fetchIPSet(); err != nil {
		return nil, err
	}
	return a.cachedAddresses, nil
}

func initAwsWaf(runtime *plugin.Runtime, args map[string]*llx.RawData) (map[string]*llx.RawData, plugin.Resource, error) {
	if len(args) > 1 {
		return args, nil, nil
	}

	connScope := ""
	if conn, ok := runtime.Connection.(*connection.AwsConnection); ok {
		connScope = conn.Scope()
	}
	scope := wafScopeArg(args, connScope)
	args["scope"] = llx.StringData(scope)

	log.Debug().Str("scope", scope).Msg("aws waf scope")

	return args, nil, nil
}

// wafScopeArg picks the scope aws.waf lists for: the scope the query names,
// else the connection's --scope. No scope means both. Defaulting to CLOUDFRONT
// reported an empty WAF estate for every account whose web ACLs are regional,
// which is most of them, and said nothing about having only looked at one half.
func wafScopeArg(args map[string]*llx.RawData, connScope string) string {
	if x, ok := args["scope"]; ok {
		scope, _ := x.Value.(string)
		return scope
	}
	return connScope
}

// wafAcross runs fn once for every scope and region in play and concatenates
// the results. CLOUDFRONT contributes one region; REGIONAL contributes the
// connection's whole region list. forRegions does the per-region work, so a
// region where WAF is unavailable contributes nothing, a region the caller may
// not read is recorded as a coverage gap, and one bad region does not discard
// the rest.
//
// A scope that fails outright does not discard the other one either: the error
// is only returned when neither scope produced anything.
func wafAcross(conn *connection.AwsConnection, scope string,
	fn func(ctx context.Context, scope, region string) ([]any, error),
) ([]any, error) {
	res := []any{}
	var firstErr error

	for _, s := range wafScopesFor(scope) {
		regions, err := wafRegionsFor(conn, s)
		if err != nil {
			return nil, err
		}

		items, err := forRegions(conn, "wafv2", regions,
			func(ctx context.Context, region string) ([]any, error) {
				return fn(ctx, s, region)
			})
		if err != nil {
			if firstErr == nil {
				firstErr = err
			}
			continue
		}
		res = append(res, items...)
	}

	if firstErr != nil && len(res) == 0 {
		return nil, firstErr
	}
	return res, nil
}

func (a *mqlAwsWaf) acls() ([]any, error) {
	conn := a.MqlRuntime.Connection.(*connection.AwsConnection)

	return wafAcross(conn, a.Scope.Data, func(ctx context.Context, scope, region string) ([]any, error) {
		svc := conn.Wafv2(region)
		acls := []any{}
		params := &wafv2.ListWebACLsInput{Scope: waftypes.Scope(scope)}
		for {
			aclsRes, err := svc.ListWebACLs(ctx, params)
			if err != nil {
				return nil, err
			}

			for _, acl := range aclsRes.WebACLs {
				mqlAcl, err := CreateResource(a.MqlRuntime, "aws.waf.acl",
					map[string]*llx.RawData{
						"__id":        llx.StringDataPtr(acl.ARN),
						"id":          llx.StringDataPtr(acl.Id),
						"scope":       llx.StringData(scope),
						"region":      llx.StringData(region),
						"arn":         llx.StringDataPtr(acl.ARN),
						"name":        llx.StringDataPtr(acl.Name),
						"description": llx.StringDataPtr(acl.Description),
					},
				)
				if err != nil {
					return nil, err
				}
				acls = append(acls, mqlAcl)
			}

			if aclsRes.NextMarker == nil {
				break
			}
			params.NextMarker = aclsRes.NextMarker
		}
		return acls, nil
	})
}

func (a *mqlAwsWafRuleStatementSqlimatchstatement) id() (string, error) {
	return a.StatementID.Data, nil
}

func (a *mqlAwsWafRuleStatementBytematchstatement) id() (string, error) {
	return a.StatementID.Data, nil
}

func (a *mqlAwsWafRuleStatementXssmatchstatement) id() (string, error) {
	return a.StatementID.Data, nil
}

func (a *mqlAwsWafRuleStatementRegexmatchstatement) id() (string, error) {
	return a.StatementID.Data, nil
}

func (a *mqlAwsWafRuleStatementGeomatchstatement) id() (string, error) {
	return a.StatementID.Data, nil
}

func (a *mqlAwsWafRuleStatementIpsetreferencestatement) id() (string, error) {
	return a.StatementID.Data, nil
}

func (a *mqlAwsWafRuleStatementLabelmatchstatement) id() (string, error) {
	return a.StatementID.Data, nil
}

func (a *mqlAwsWafRuleStatementManagedrulegroupstatement) id() (string, error) {
	return a.StatementID.Data, nil
}

func (a *mqlAwsWafRuleStatementNotstatement) id() (string, error) {
	return a.StatementID.Data, nil
}

func (a *mqlAwsWafRuleStatementOrstatement) id() (string, error) {
	return a.StatementID.Data, nil
}

func (a *mqlAwsWafRuleStatementAndstatement) id() (string, error) {
	return a.StatementID.Data, nil
}

func (a *mqlAwsWafRuleStatementRatebasedstatement) id() (string, error) {
	return a.StatementID.Data, nil
}

func (a *mqlAwsWafRuleStatementRegexpatternsetreferencestatement) id() (string, error) {
	return a.StatementID.Data, nil
}

func (a *mqlAwsWafRuleStatementRulegroupreferencestatement) id() (string, error) {
	return a.StatementID.Data, nil
}

func (a *mqlAwsWafRuleStatementSizeconstraintstatement) id() (string, error) {
	return a.StatementID.Data, nil
}

func (a *mqlAwsWafRuleFieldtomatch) id() (string, error) {
	return a.StatementID.Data, nil
}

func (a *mqlAwsWafRuleFieldtomatchBody) id() (string, error) {
	return a.StatementID.Data, nil
}

func (a *mqlAwsWafRuleFieldtomatchJsonbody) id() (string, error) {
	return a.StatementID.Data, nil
}

func (a *mqlAwsWafRuleFieldtomatchCookie) id() (string, error) {
	return a.StatementID.Data, nil
}

func (a *mqlAwsWafRuleFieldtomatchHeaders) id() (string, error) {
	return a.StatementID.Data, nil
}

func (a *mqlAwsWafRuleFieldtomatchHeaderorder) id() (string, error) {
	return a.StatementID.Data, nil
}

func (a *mqlAwsWafRuleFieldtomatchSingleheader) id() (string, error) {
	return a.StatementID.Data, nil
}

func (a *mqlAwsWafRuleFieldtomatchSinglequeryargument) id() (string, error) {
	return a.StatementID.Data, nil
}

func (a *mqlAwsWafRuleFieldtomatchHeadersMatchpattern) id() (string, error) {
	return a.StatementID.Data, nil
}

func (a *mqlAwsWafRuleFieldtomatchJsonbodyMatchpattern) id() (string, error) {
	return a.StatementID.Data, nil
}

func (a *mqlAwsWafRuleFieldtomatchJa3fingerprint) id() (string, error) {
	return a.StatementID.Data, nil
}

func (a *mqlAwsWafRulegroup) rules() ([]any, error) {
	conn := a.MqlRuntime.Connection.(*connection.AwsConnection)

	scope := waftypes.Scope(a.Scope.Data)
	ctx := context.Background()
	svc := conn.Wafv2(a.Region.Data)
	rules := []any{}
	params := &wafv2.GetRuleGroupInput{
		Id:    &a.Id.Data,
		Name:  &a.Name.Data,
		Scope: scope,
	}
	ruleGroupDetails, err := svc.GetRuleGroup(ctx, params)
	if err != nil {
		return nil, err
	}
	if ruleGroupDetails.RuleGroup == nil {
		return nil, errors.New("GetRuleGroup returned no rule group for " + a.Name.Data)
	}
	for _, rule := range ruleGroupDetails.RuleGroup.Rules {
		if rule.Name == nil {
			log.Debug().Str("rulegroup", a.Arn.Data).Msg("skipping a rule group rule with no name")
			continue
		}
		ruleID := a.Arn.Data + "/" + *rule.Name
		mqlStatement, err := createStatementResource(a.MqlRuntime, rule.Statement, rule.Name, ruleID)
		if err != nil {
			return nil, err
		}
		ruleAction, err := createActionResource(a.MqlRuntime, rule.Action, rule.Name, ruleID)
		if err != nil {
			return nil, err
		}
		mqlVisibility, err := newMqlWafVisibilityConfig(a.MqlRuntime, ruleID, rule.VisibilityConfig)
		if err != nil {
			return nil, err
		}
		mqlRule, err := CreateResource(a.MqlRuntime, "aws.waf.rule",
			map[string]*llx.RawData{
				"id":               llx.StringData(ruleID),
				"name":             llx.StringDataPtr(rule.Name),
				"priority":         llx.IntData(int64(rule.Priority)),
				"action":           llx.ResourceData(ruleAction, "aws.waf.rule.action"),
				"overrideAction":   llx.StringData(wafOverrideActionString(rule.OverrideAction)),
				"visibilityConfig": llx.DictData(wafVisibilityConfigToDict(rule.VisibilityConfig)),
				"ruleLabels":       llx.ArrayData(wafRuleLabelsToInterface(rule.RuleLabels), types.String),
				"statement":        llx.ResourceData(mqlStatement, "aws.waf.rule.statement"),
				"belongsTo":        llx.StringData(a.Arn.Data),
				"visibility":       llx.ResourceData(mqlVisibility, "aws.waf.visibilityConfig"),
			},
		)
		if err != nil {
			return nil, err
		}
		rules = append(rules, mqlRule)
	}
	return rules, nil
}

func (a *mqlAwsWaf) ruleGroups() ([]any, error) {
	conn := a.MqlRuntime.Connection.(*connection.AwsConnection)

	return wafAcross(conn, a.Scope.Data, func(ctx context.Context, scope, region string) ([]any, error) {
		svc := conn.Wafv2(region)
		res := []any{}
		params := &wafv2.ListRuleGroupsInput{Scope: waftypes.Scope(scope)}
		for {
			listRes, err := svc.ListRuleGroups(ctx, params)
			if err != nil {
				return nil, err
			}

			for _, ruleGroup := range listRes.RuleGroups {
				mqlRes, err := CreateResource(a.MqlRuntime, "aws.waf.rulegroup",
					map[string]*llx.RawData{
						"__id":        llx.StringDataPtr(ruleGroup.ARN),
						"id":          llx.StringDataPtr(ruleGroup.Id),
						"arn":         llx.StringDataPtr(ruleGroup.ARN),
						"name":        llx.StringDataPtr(ruleGroup.Name),
						"description": llx.StringDataPtr(ruleGroup.Description),
						"scope":       llx.StringData(scope),
						"region":      llx.StringData(region),
					},
				)
				if err != nil {
					return nil, err
				}
				res = append(res, mqlRes)
			}

			if listRes.NextMarker == nil {
				break
			}
			params.NextMarker = listRes.NextMarker
		}
		return res, nil
	})
}

func (a *mqlAwsWaf) ipSets() ([]any, error) {
	conn := a.MqlRuntime.Connection.(*connection.AwsConnection)

	return wafAcross(conn, a.Scope.Data, func(ctx context.Context, scope, region string) ([]any, error) {
		svc := conn.Wafv2(region)
		res := []any{}
		params := &wafv2.ListIPSetsInput{Scope: waftypes.Scope(scope)}
		for {
			listRes, err := svc.ListIPSets(ctx, params)
			if err != nil {
				return nil, err
			}

			for _, ipset := range listRes.IPSets {
				mqlRes, err := CreateResource(a.MqlRuntime, "aws.waf.ipset",
					map[string]*llx.RawData{
						"__id":        llx.StringDataPtr(ipset.ARN),
						"id":          llx.StringDataPtr(ipset.Id),
						"arn":         llx.StringDataPtr(ipset.ARN),
						"name":        llx.StringDataPtr(ipset.Name),
						"description": llx.StringDataPtr(ipset.Description),
						"scope":       llx.StringData(scope),
						"region":      llx.StringData(region),
					},
				)
				if err != nil {
					return nil, err
				}
				res = append(res, mqlRes)
			}

			if listRes.NextMarker == nil {
				break
			}
			params.NextMarker = listRes.NextMarker
		}
		return res, nil
	})
}

func (a *mqlAwsWafAcl) rules() ([]any, error) {
	if err := a.fetchACLDetails(); err != nil {
		return nil, err
	}
	rules := []any{}
	for _, rule := range a.cachedRules {
		ruleID := a.Arn.Data + "/" + *rule.Name
		mqlStatement, err := createStatementResource(a.MqlRuntime, rule.Statement, rule.Name, ruleID)
		if err != nil {
			return nil, err
		}
		ruleAction, err := createActionResource(a.MqlRuntime, rule.Action, rule.Name, ruleID)
		if err != nil {
			return nil, err
		}
		mqlVisibility, err := newMqlWafVisibilityConfig(a.MqlRuntime, ruleID, rule.VisibilityConfig)
		if err != nil {
			return nil, err
		}
		mqlRule, err := CreateResource(a.MqlRuntime, "aws.waf.rule",
			map[string]*llx.RawData{
				"id":               llx.StringData(ruleID),
				"name":             llx.StringDataPtr(rule.Name),
				"priority":         llx.IntData(int64(rule.Priority)),
				"action":           llx.ResourceData(ruleAction, "aws.waf.rule.action"),
				"overrideAction":   llx.StringData(wafOverrideActionString(rule.OverrideAction)),
				"visibilityConfig": llx.DictData(wafVisibilityConfigToDict(rule.VisibilityConfig)),
				"ruleLabels":       llx.ArrayData(wafRuleLabelsToInterface(rule.RuleLabels), types.String),
				"statement":        llx.ResourceData(mqlStatement, "aws.waf.rule.statement"),
				"belongsTo":        llx.StringData(a.Arn.Data),
				"visibility":       llx.ResourceData(mqlVisibility, "aws.waf.visibilityConfig"),
			},
		)
		if err != nil {
			return nil, err
		}
		rules = append(rules, mqlRule)
	}
	return rules, nil
}

func createActionResource(runtime *plugin.Runtime, ruleAction *waftypes.RuleAction, ruleName *string, ruleID string) (plugin.Resource, error) {
	var mqlAction plugin.Resource
	var err error

	var action string
	responseCode := ""
	if ruleAction != nil {
		if ruleAction.Allow != nil {
			action = "allow"
		}

		if ruleAction.Block != nil {
			action = "block"
			if ruleAction.Block.CustomResponse != nil && ruleAction.Block.CustomResponse.ResponseCode != nil {
				responseCode = strconv.Itoa(int(*ruleAction.Block.CustomResponse.ResponseCode))
			} else {
				responseCode = "403" // Default for Block
			}
		}

		if ruleAction.Count != nil {
			action = "count"
		}
		if ruleAction.Captcha != nil {
			action = "captcha"
		}
		if ruleAction.Challenge != nil {
			action = "challenge"
		}
	}
	mqlAction, err = CreateResource(runtime, "aws.waf.rule.action", map[string]*llx.RawData{
		"__id":         llx.StringData(ruleID + "/action"),
		"ruleName":     llx.StringDataPtr(ruleName),
		"action":       llx.StringData(action),
		"responseCode": llx.StringData(responseCode),
	})
	return mqlAction, err
}

// wafRuleActionOverridesToMap flattens the per-rule action overrides of a
// managed rule group into a rule-name to action map. The action names match
// those of aws.waf.rule.action, so a rule flipped to "count" reads the same on
// both.
func wafRuleActionOverridesToMap(overrides []waftypes.RuleActionOverride) map[string]any {
	res := make(map[string]any, len(overrides))
	for _, override := range overrides {
		name := convert.ToValue(override.Name)
		if name == "" {
			continue
		}
		res[name] = wafRuleActionString(override.ActionToUse)
	}
	return res
}

// wafRuleActionString names the single action set on a RuleAction union.
// It returns "" when no action is set, so an unset override never reads as an
// allow.
func wafRuleActionString(action *waftypes.RuleAction) string {
	if action == nil {
		return ""
	}
	switch {
	case action.Allow != nil:
		return "allow"
	case action.Block != nil:
		return "block"
	case action.Count != nil:
		return "count"
	case action.Captcha != nil:
		return "captcha"
	case action.Challenge != nil:
		return "challenge"
	}
	return ""
}

func createStatementResource(runtime *plugin.Runtime, statement *waftypes.Statement, ruleName *string, ruleID string) (plugin.Resource, error) {
	var err error
	var sqlimatchstatement plugin.Resource
	var xssmatchstatement plugin.Resource
	var bytematchstatement plugin.Resource
	var regexmatchstatement plugin.Resource
	var geomatchstatement plugin.Resource
	var ipsetreferencestatement plugin.Resource
	var labelmatchstatement plugin.Resource
	var managedrulegroupstatement plugin.Resource
	var andStatement plugin.Resource
	var notstatement plugin.Resource
	var orstatement plugin.Resource
	var ratebasedstatement plugin.Resource
	var regexpatternsetreferencestatement plugin.Resource
	var rulegroupreferencestatement plugin.Resource
	var sizeconstraintstatement plugin.Resource
	var statementJson map[string]any
	mqlStatementID := ruleID + "/" + uuid.New().String()
	var kind string
	if statement != nil {
		statementJson, err = convert.JsonToDict(statement)
		if err != nil {
			return nil, err
		}
		if statement.RegexMatchStatement != nil {
			kind = "RegexMatchStatement"
			var fieldToMatch plugin.Resource
			fieldToMatch, err = createFieldToMatchResource(runtime, statement.RegexMatchStatement.FieldToMatch, ruleName, mqlStatementID)
			if err != nil {
				return nil, err
			}
			regexmatchstatement, err = CreateResource(runtime, "aws.waf.rule.statement.regexmatchstatement", map[string]*llx.RawData{
				"statementID":  llx.StringData(mqlStatementID),
				"ruleName":     llx.StringDataPtr(ruleName),
				"fieldToMatch": llx.ResourceData(fieldToMatch, "aws.waf.rule.statement.regexmatchstatement.fieldtomatch"),
				"regexString":  llx.StringDataPtr(statement.RegexMatchStatement.RegexString),
			})
			if err != nil {
				return nil, err
			}
		}
		if statement.ByteMatchStatement != nil {
			kind = "ByteMatchStatement"
			var fieldToMatch plugin.Resource
			fieldToMatch, err = createFieldToMatchResource(runtime, statement.ByteMatchStatement.FieldToMatch, ruleName, mqlStatementID)
			if err != nil {
				return nil, err
			}
			bytematchstatement, err = CreateResource(runtime, "aws.waf.rule.statement.bytematchstatement", map[string]*llx.RawData{
				"statementID":  llx.StringData(mqlStatementID),
				"ruleName":     llx.StringDataPtr(ruleName),
				"fieldToMatch": llx.ResourceData(fieldToMatch, "aws.waf.rule.fieldtomatch"),
				"searchString": llx.StringData(string(statement.ByteMatchStatement.SearchString)),
			})
			if err != nil {
				return nil, err
			}
		}
		if statement.XssMatchStatement != nil {
			kind = "XssMatchStatement"
			var fieldToMatch plugin.Resource
			fieldToMatch, err = createFieldToMatchResource(runtime, statement.XssMatchStatement.FieldToMatch, ruleName, mqlStatementID)
			if err != nil {
				return nil, err
			}
			xssmatchstatement, err = CreateResource(runtime, "aws.waf.rule.statement.xssmatchstatement", map[string]*llx.RawData{
				"statementID":  llx.StringData(mqlStatementID),
				"ruleName":     llx.StringDataPtr(ruleName),
				"fieldToMatch": llx.ResourceData(fieldToMatch, "aws.waf.rule.fieldtomatch"),
			})
			if err != nil {
				return nil, err
			}
		}
		if statement.SqliMatchStatement != nil {
			kind = "SqliMatchStatement"
			var fieldToMatch plugin.Resource
			fieldToMatch, err := createFieldToMatchResource(runtime, statement.SqliMatchStatement.FieldToMatch, ruleName, mqlStatementID)
			if err != nil {
				return nil, err
			}
			sqlimatchstatement, err = CreateResource(runtime, "aws.waf.rule.statement.sqlimatchstatement", map[string]*llx.RawData{
				"statementID":      llx.StringData(mqlStatementID),
				"ruleName":         llx.StringDataPtr(ruleName),
				"fieldToMatch":     llx.ResourceData(fieldToMatch, "aws.waf.rule.fieldtomatch"),
				"sensitivityLevel": llx.StringData(string(statement.SqliMatchStatement.SensitivityLevel)),
			})
			if err != nil {
				return nil, err
			}
		}
		if statement.GeoMatchStatement != nil {
			kind = "GeoMatchStatement"
			var countryCodes []string
			for _, countryCode := range statement.GeoMatchStatement.CountryCodes {
				countryCodes = append(countryCodes, string(countryCode))
			}
			countryCodesArray := convert.SliceAnyToInterface(countryCodes)
			geomatchstatement, err = CreateResource(runtime, "aws.waf.rule.statement.geomatchstatement", map[string]*llx.RawData{
				"statementID":  llx.StringData(mqlStatementID),
				"ruleName":     llx.StringDataPtr(ruleName),
				"countryCodes": llx.ArrayData(countryCodesArray, types.String),
			})
			if err != nil {
				return nil, err
			}
		}
		if statement.IPSetReferenceStatement != nil {
			kind = "IPSetReferenceStatement"
			var IPSetForwardedIPConfig plugin.Resource
			if statement.IPSetReferenceStatement.IPSetForwardedIPConfig != nil {
				IPSetForwardedIPConfig, err = CreateResource(runtime, "aws.waf.rule.statement.ipsetreferencestatement.ipsetforwardedipconfig", map[string]*llx.RawData{
					"__id":             llx.StringData(mqlStatementID + "/ipsetforwardedipconfig"),
					"statementID":      llx.StringData(mqlStatementID),
					"ruleName":         llx.StringDataPtr(ruleName),
					"headerName":       llx.StringDataPtr(statement.IPSetReferenceStatement.IPSetForwardedIPConfig.HeaderName),
					"position":         llx.StringData(string(statement.IPSetReferenceStatement.IPSetForwardedIPConfig.Position)),
					"fallbackBehavior": llx.StringData(string(statement.IPSetReferenceStatement.IPSetForwardedIPConfig.FallbackBehavior)),
				})
				if err != nil {
					return nil, err
				}
			}
			ipsetreferencestatement, err = CreateResource(runtime, "aws.waf.rule.statement.ipsetreferencestatement", map[string]*llx.RawData{
				"statementID":            llx.StringData(mqlStatementID),
				"ruleName":               llx.StringDataPtr(ruleName),
				"arn":                    llx.StringDataPtr(statement.IPSetReferenceStatement.ARN),
				"ipSetForwardedIPConfig": llx.ResourceData(IPSetForwardedIPConfig, "aws.waf.rule.statement.ipsetreferencestatement.ipsetforwardedipconfig"),
			})
			if err != nil {
				return nil, err
			}
		}
		if statement.LabelMatchStatement != nil {
			kind = "LabelMatchStatement"
			labelmatchstatement, err = CreateResource(runtime, "aws.waf.rule.statement.labelmatchstatement", map[string]*llx.RawData{
				"statementID": llx.StringData(mqlStatementID),
				"ruleName":    llx.StringDataPtr(ruleName),
				"key":         llx.StringDataPtr(statement.LabelMatchStatement.Key),
				"scope":       llx.StringData(string(statement.LabelMatchStatement.Scope)),
			})
			if err != nil {
				return nil, err
			}
		}
		if statement.ManagedRuleGroupStatement != nil {
			kind = "ManagedRuleGroupStatement"
			excludedRules := make([]any, 0, len(statement.ManagedRuleGroupStatement.ExcludedRules))
			for _, excluded := range statement.ManagedRuleGroupStatement.ExcludedRules {
				excludedRules = append(excludedRules, convert.ToValue(excluded.Name))
			}
			managedrulegroupstatement, err = CreateResource(runtime, "aws.waf.rule.statement.managedrulegroupstatement", map[string]*llx.RawData{
				"statementID":         llx.StringData(mqlStatementID),
				"ruleName":            llx.StringDataPtr(ruleName),
				"name":                llx.StringDataPtr(statement.ManagedRuleGroupStatement.Name),
				"vendorName":          llx.StringDataPtr(statement.ManagedRuleGroupStatement.VendorName),
				"version":             llx.StringDataPtr(statement.ManagedRuleGroupStatement.Version),
				"ruleActionOverrides": llx.MapData(wafRuleActionOverridesToMap(statement.ManagedRuleGroupStatement.RuleActionOverrides), types.String),
				"excludedRules":       llx.ArrayData(excludedRules, types.String),
			})
			if err != nil {
				return nil, err
			}
		}
		if statement.AndStatement != nil {
			kind = "AndStatement"
			var statements []any
			for _, statement := range statement.AndStatement.Statements {
				andStatementMqlStatement, err := createStatementResource(runtime, &statement, ruleName, ruleID)
				if err != nil {
					return nil, err
				}
				statements = append(statements, andStatementMqlStatement)
			}
			andStatement, err = CreateResource(runtime, "aws.waf.rule.statement.andstatement", map[string]*llx.RawData{
				"statementID": llx.StringData(mqlStatementID),
				"statements":  llx.ArrayData(statements, types.ResourceLike),
				"ruleName":    llx.StringDataPtr(ruleName),
			})
			if err != nil {
				return nil, err
			}
		}
		if statement.NotStatement != nil {
			kind = "NotStatement"
			var notStatementMqlStatement plugin.Resource
			notStatementMqlStatement, err = createStatementResource(runtime, statement.NotStatement.Statement, ruleName, ruleID)
			if err != nil {
				return nil, err
			}
			notstatement, err = CreateResource(runtime, "aws.waf.rule.statement.notstatement", map[string]*llx.RawData{
				"statementID": llx.StringData(mqlStatementID),
				"statement":   llx.ResourceData(notStatementMqlStatement, "aws.waf.rule.statement.notstatement"),
				"ruleName":    llx.StringDataPtr(ruleName),
			})
			if err != nil {
				return nil, err
			}
		}
		if statement.OrStatement != nil {
			kind = "OrStatement"
			var statements []any
			for _, statement := range statement.OrStatement.Statements {
				orStatementMqlStatement, err := createStatementResource(runtime, &statement, ruleName, ruleID)
				if err != nil {
					return nil, err
				}
				statements = append(statements, orStatementMqlStatement)
			}
			orstatement, err = CreateResource(runtime, "aws.waf.rule.statement.orstatement", map[string]*llx.RawData{
				"statementID": llx.StringData(mqlStatementID),
				"statements":  llx.ArrayData(statements, types.ResourceLike),
				"ruleName":    llx.StringDataPtr(ruleName),
			})
			if err != nil {
				return nil, err
			}
		}
		if statement.RateBasedStatement != nil {
			kind = "RateBasedStatement"
			rbs := statement.RateBasedStatement
			customKeys, err := convert.JsonToDictSlice(rbs.CustomKeys)
			if err != nil {
				return nil, err
			}
			// A rate limit that only counts a subset of requests carries a
			// scope-down statement; without one the limit applies to everything
			// the web ACL sees.
			scopeDown := llx.NilData
			if rbs.ScopeDownStatement != nil {
				mqlScopeDown, err := createStatementResource(runtime, rbs.ScopeDownStatement, ruleName, ruleID)
				if err != nil {
					return nil, err
				}
				scopeDown = llx.ResourceData(mqlScopeDown, "aws.waf.rule.statement")
			}
			ratebasedstatement, err = CreateResource(runtime, "aws.waf.rule.statement.ratebasedstatement", map[string]*llx.RawData{
				"statementID":         llx.StringData(mqlStatementID),
				"ruleName":            llx.StringDataPtr(ruleName),
				"limit":               llx.IntDataDefault(rbs.Limit, 0),
				"evaluationWindowSec": llx.IntData(rbs.EvaluationWindowSec),
				"aggregateKeyType":    llx.StringData(string(rbs.AggregateKeyType)),
				"customKeys":          llx.ArrayData(customKeys, types.Dict),
				"scopeDownStatement":  scopeDown,
			})
			if err != nil {
				return nil, err
			}
		}
		if statement.RegexPatternSetReferenceStatement != nil {
			kind = "RegexPatternSetReferenceStatement"
			var fieldToMatch plugin.Resource
			fieldToMatch, err = createFieldToMatchResource(runtime, statement.RegexPatternSetReferenceStatement.FieldToMatch, ruleName, mqlStatementID)
			if err != nil {
				return nil, err
			}
			regexpatternsetreferencestatement, err = CreateResource(runtime, "aws.waf.rule.statement.regexpatternsetreferencestatement", map[string]*llx.RawData{
				"statementID":  llx.StringData(mqlStatementID),
				"ruleName":     llx.StringDataPtr(ruleName),
				"arn":          llx.StringDataPtr(statement.RegexPatternSetReferenceStatement.ARN),
				"fieldToMatch": llx.ResourceData(fieldToMatch, "aws.waf.rule.fieldtomatch"),
			})
			if err != nil {
				return nil, err
			}
		}
		if statement.RuleGroupReferenceStatement != nil {
			kind = "RuleGroupReferenceStatement"
			excludeRules := convert.SliceAnyToInterface(statement.RuleGroupReferenceStatement.ExcludedRules)
			rulegroupreferencestatement, err = CreateResource(runtime, "aws.waf.rule.statement.rulegroupreferencestatement", map[string]*llx.RawData{
				"statementID":  llx.StringData(mqlStatementID),
				"ruleName":     llx.StringDataPtr(ruleName),
				"arn":          llx.StringDataPtr(statement.RuleGroupReferenceStatement.ARN),
				"excludeRules": llx.ArrayData(excludeRules, types.String),
			})
			if err != nil {
				return nil, err
			}
		}
		if statement.SizeConstraintStatement != nil {
			kind = "SizeConstraintStatement"
			var fieldToMatch plugin.Resource
			fieldToMatch, err = createFieldToMatchResource(runtime, statement.SizeConstraintStatement.FieldToMatch, ruleName, mqlStatementID)
			if err != nil {
				return nil, err
			}
			sizeconstraintstatement, err = CreateResource(runtime, "aws.waf.rule.statement.sizeconstraintstatement", map[string]*llx.RawData{
				"statementID":        llx.StringData(mqlStatementID),
				"ruleName":           llx.StringDataPtr(ruleName),
				"size":               llx.IntData(statement.SizeConstraintStatement.Size),
				"comparisonOperator": llx.StringData(string(statement.SizeConstraintStatement.ComparisonOperator)),
				"fieldToMatch":       llx.ResourceData(fieldToMatch, "aws.waf.rule.fieldtomatch"),
			})
			if err != nil {
				return nil, err
			}
		}
	}
	var mqlStatement plugin.Resource
	mqlStatement, err = CreateResource(runtime, "aws.waf.rule.statement",
		map[string]*llx.RawData{
			"id":                                llx.StringData(mqlStatementID),
			"kind":                              llx.StringData(kind),
			"json":                              llx.DictData(statementJson),
			"regexMatchStatement":               llx.ResourceData(regexmatchstatement, "aws.waf.rule.statement.regexmatchstatement"),
			"byteMatchStatement":                llx.ResourceData(bytematchstatement, "aws.waf.rule.statement.bytematchstatement"),
			"xssMatchStatement":                 llx.ResourceData(xssmatchstatement, "aws.waf.rule.statement.xssmatchstatement"),
			"sqliMatchStatement":                llx.ResourceData(sqlimatchstatement, "aws.waf.rule.statement.sqlimatchstatement"),
			"geoMatchStatement":                 llx.ResourceData(geomatchstatement, "aws.waf.rule.statement.geomatchstatement"),
			"ipSetReferenceStatement":           llx.ResourceData(ipsetreferencestatement, "aws.waf.rule.statement.ipsetreferencestatement"),
			"labelMatchStatement":               llx.ResourceData(labelmatchstatement, "aws.waf.rule.statement.labelmatchstatement"),
			"managedRuleGroupStatement":         llx.ResourceData(managedrulegroupstatement, "aws.waf.rule.statement.managedrulegroupstatement"),
			"notStatement":                      llx.ResourceData(notstatement, "aws.waf.rule.statement.notstatement"),
			"orStatement":                       llx.ResourceData(orstatement, "aws.waf.rule.statement.orstatement"),
			"andStatement":                      llx.ResourceData(andStatement, "aws.waf.rule.statement.andStatement"),
			"rateBasedStatement":                llx.ResourceData(ratebasedstatement, "aws.waf.rule.statement.ratebasedstatement"),
			"regexPatternSetReferenceStatement": llx.ResourceData(regexpatternsetreferencestatement, "aws.waf.rule.statement.regexpatternsetreferencestatement"),
			"ruleGroupReferenceStatement":       llx.ResourceData(rulegroupreferencestatement, "aws.waf.rule.statement.rulegroupreferencestatement"),
			"sizeConstraintStatement":           llx.ResourceData(sizeconstraintstatement, "aws.waf.rule.statement.sizeconstraintstatement"),
		},
	)

	return mqlStatement, nil
}

func createFieldToMatchResource(runtime *plugin.Runtime, fieldToMatch *waftypes.FieldToMatch, ruleName *string, mqlStatementID string) (plugin.Resource, error) {
	var err error
	var singleHeader plugin.Resource
	var singleQueryArgument plugin.Resource
	var body plugin.Resource
	var cookie plugin.Resource
	var headerOrder plugin.Resource
	var headers plugin.Resource
	var ja3Fingerprint plugin.Resource
	var jsonBody plugin.Resource
	var target string
	if fieldToMatch.SingleHeader != nil {
		target = "SingleHeader"
		singleHeader, err = CreateResource(runtime, "aws.waf.rule.fieldtomatch.singleheader", map[string]*llx.RawData{
			"statementID": llx.StringData(mqlStatementID),
			"ruleName":    llx.StringDataPtr(ruleName),
			"name":        llx.StringDataPtr(fieldToMatch.SingleHeader.Name),
		})
		if err != nil {
			return nil, err
		}
	}
	if fieldToMatch.SingleQueryArgument != nil {
		target = "SingleQueryArgument"
		singleQueryArgument, err = CreateResource(runtime, "aws.waf.rule.fieldtomatch.singlequeryargument", map[string]*llx.RawData{
			"statementID": llx.StringData(mqlStatementID),
			"ruleName":    llx.StringDataPtr(ruleName),
			"name":        llx.StringDataPtr(fieldToMatch.SingleQueryArgument.Name),
		})
		if err != nil {
			return nil, err
		}
	}
	if fieldToMatch.Body != nil {
		target = "Body"
		body, err = CreateResource(runtime, "aws.waf.rule.fieldtomatch.body", map[string]*llx.RawData{
			"statementID":      llx.StringData(mqlStatementID),
			"ruleName":         llx.StringDataPtr(ruleName),
			"overSizeHandling": llx.StringData(string(fieldToMatch.Body.OversizeHandling)),
		})
		if err != nil {
			return nil, err
		}
	}
	if fieldToMatch.Cookies != nil {
		target = "Cookies"
		cookie, err = CreateResource(runtime, "aws.waf.rule.fieldtomatch.cookie", map[string]*llx.RawData{
			"statementID":      llx.StringData(mqlStatementID),
			"ruleName":         llx.StringDataPtr(ruleName),
			"overSizeHandling": llx.StringData(string(fieldToMatch.Cookies.OversizeHandling)),
		})
		if err != nil {
			return nil, err
		}
	}
	if fieldToMatch.HeaderOrder != nil {
		target = "HeaderOrder"
		headerOrder, err = CreateResource(runtime, ResourceAwsWafRuleFieldtomatchHeaderorder, map[string]*llx.RawData{
			"__id":             llx.StringData(mqlStatementID + "/headerOrder"),
			"statementID":      llx.StringData(mqlStatementID),
			"ruleName":         llx.StringDataPtr(ruleName),
			"overSizeHandling": llx.StringData(string(fieldToMatch.HeaderOrder.OversizeHandling)),
		})
		if err != nil {
			return nil, err
		}
	}
	if fieldToMatch.JA3Fingerprint != nil {
		target = "JA3Fingerprint"
		ja3Fingerprint, err = CreateResource(runtime, "aws.waf.rule.fieldtomatch.ja3fingerprint", map[string]*llx.RawData{
			"statementID":      llx.StringData(mqlStatementID),
			"ruleName":         llx.StringDataPtr(ruleName),
			"fallbackBehavior": llx.StringData(string(fieldToMatch.JA3Fingerprint.FallbackBehavior)),
		})
		if err != nil {
			return nil, err
		}
	}

	if fieldToMatch.Headers != nil {
		target = "Headers"
		var matchPattern plugin.Resource
		if fieldToMatch.Headers.MatchPattern != nil {
			includeHeaders := convert.SliceAnyToInterface(fieldToMatch.Headers.MatchPattern.IncludedHeaders)
			excludeHeaders := convert.SliceAnyToInterface(fieldToMatch.Headers.MatchPattern.ExcludedHeaders)
			matchPattern, err = CreateResource(runtime, ResourceAwsWafRuleFieldtomatchHeadersMatchpattern, map[string]*llx.RawData{
				"__id":           llx.StringData(mqlStatementID + "/headers/matchPattern"),
				"statementID":    llx.StringData(mqlStatementID),
				"ruleName":       llx.StringDataPtr(ruleName),
				"all":            llx.BoolData(fieldToMatch.Headers.MatchPattern.All != nil),
				"includeHeaders": llx.ArrayData(includeHeaders, types.String),
				"excludeHeaders": llx.ArrayData(excludeHeaders, types.String),
			})
			if err != nil {
				return nil, err
			}
		}
		headers, err = CreateResource(runtime, ResourceAwsWafRuleFieldtomatchHeaders, map[string]*llx.RawData{
			"__id":             llx.StringData(mqlStatementID + "/headers"),
			"statementID":      llx.StringData(mqlStatementID),
			"ruleName":         llx.StringDataPtr(ruleName),
			"matchPattern":     llx.ResourceData(matchPattern, ResourceAwsWafRuleFieldtomatchHeadersMatchpattern),
			"overSizeHandling": llx.StringData(string(fieldToMatch.Headers.OversizeHandling)),
			"matchScope":       llx.StringData(string(fieldToMatch.Headers.MatchScope)),
		})
		if err != nil {
			return nil, err
		}
	}
	if fieldToMatch.JsonBody != nil {
		target = "JsonBody"
		var matchPattern plugin.Resource
		if fieldToMatch.JsonBody.MatchPattern != nil {
			includePathsArray := convert.SliceAnyToInterface(fieldToMatch.JsonBody.MatchPattern.IncludedPaths)
			matchPattern, err = CreateResource(runtime, "aws.waf.rule.fieldtomatch.jsonbody.matchpattern", map[string]*llx.RawData{
				"statementID":  llx.StringData(mqlStatementID),
				"ruleName":     llx.StringDataPtr(ruleName),
				"all":          llx.BoolData(fieldToMatch.JsonBody.MatchPattern.All != nil),
				"includePaths": llx.ArrayData(includePathsArray, types.String),
			})
			if err != nil {
				return nil, err
			}
		}
		jsonBody, err = CreateResource(runtime, "aws.waf.rule.fieldtomatch.jsonbody", map[string]*llx.RawData{
			"statementID":             llx.StringData(mqlStatementID),
			"ruleName":                llx.StringDataPtr(ruleName),
			"overSizeHandling":        llx.StringData(string(fieldToMatch.JsonBody.OversizeHandling)),
			"invalidFallbackBehavior": llx.StringData(string(fieldToMatch.JsonBody.InvalidFallbackBehavior)),
			"matchScope":              llx.StringData(string(fieldToMatch.JsonBody.MatchScope)),
			"matchPattern":            llx.ResourceData(matchPattern, "aws.waf.rule.fieldtomatch.jsonbody.matchpattern"),
		})
		if err != nil {
			return nil, err
		}
	}
	if fieldToMatch.QueryString != nil {
		target = "QueryString"
	}
	if fieldToMatch.Method != nil {
		target = "Method"
	}
	if fieldToMatch.UriPath != nil {
		target = "UriPath"
	}
	if fieldToMatch.AllQueryArguments != nil {
		target = "allQueryArguments"
	}
	mqlFieldToMatch, err := CreateResource(runtime, "aws.waf.rule.fieldtomatch", map[string]*llx.RawData{
		"statementID":         llx.StringData(mqlStatementID),
		"target":              llx.StringData(target),
		"ruleName":            llx.StringDataPtr(ruleName),
		"queryString":         llx.BoolData(fieldToMatch.QueryString != nil),
		"method":              llx.BoolData(fieldToMatch.Method != nil),
		"uriPath":             llx.BoolData(fieldToMatch.UriPath != nil),
		"allQueryArguments":   llx.BoolData(fieldToMatch.AllQueryArguments != nil),
		"singleHeader":        llx.ResourceData(singleHeader, "aws.waf.rule.fieldtomatch.singleheader"),
		"singleQueryArgument": llx.ResourceData(singleQueryArgument, "aws.waf.rule.fieldtomatch.singlequeryargument"),
		"body":                llx.ResourceData(body, "aws.waf.rule.fieldtomatch.body"),
		"cookie":              llx.ResourceData(cookie, "aws.waf.rule.fieldtomatch.cookie"),
		"headerOrder":         llx.ResourceData(headerOrder, "aws.waf.rule.fieldToMatch.headerorder"),
		"headers":             llx.ResourceData(headers, "aws.waf.rule.fieldToMatch.headers"),
		"ja3Fingerprint":      llx.ResourceData(ja3Fingerprint, "aws.waf.rule.fieldToMatch.ja3fingerprint"),
		"jsonBody":            llx.ResourceData(jsonBody, "aws.waf.rule.fieldToMatch.jsonbody"),
	})
	if err != nil {
		return nil, err
	}

	return mqlFieldToMatch, nil
}

func (a *mqlAwsWafRegexPatternSet) id() (string, error) {
	return a.Arn.Data, nil
}

func (a *mqlAwsWaf) regexPatternSets() ([]any, error) {
	conn := a.MqlRuntime.Connection.(*connection.AwsConnection)

	return wafAcross(conn, a.Scope.Data, func(ctx context.Context, scopeString, region string) ([]any, error) {
		svc := conn.Wafv2(region)
		scope := waftypes.Scope(scopeString)
		res := []any{}
		params := &wafv2.ListRegexPatternSetsInput{Scope: scope}
		for {
			setsRes, err := svc.ListRegexPatternSets(ctx, params)
			if err != nil {
				return nil, err
			}

			for _, summary := range setsRes.RegexPatternSets {
				getParams := &wafv2.GetRegexPatternSetInput{
					Id:    summary.Id,
					Name:  summary.Name,
					Scope: scope,
				}
				details, err := svc.GetRegexPatternSet(ctx, getParams)
				if err != nil {
					return nil, err
				}
				regexes := []any{}
				if details.RegexPatternSet != nil {
					for _, r := range details.RegexPatternSet.RegularExpressionList {
						if r.RegexString != nil {
							regexes = append(regexes, *r.RegexString)
						}
					}
				}
				mqlSet, err := CreateResource(a.MqlRuntime, "aws.waf.regexPatternSet",
					map[string]*llx.RawData{
						"__id":               llx.StringDataPtr(summary.ARN),
						"id":                 llx.StringDataPtr(summary.Id),
						"arn":                llx.StringDataPtr(summary.ARN),
						"name":               llx.StringDataPtr(summary.Name),
						"description":        llx.StringDataPtr(summary.Description),
						"scope":              llx.StringData(scopeString),
						"region":             llx.StringData(region),
						"regularExpressions": llx.ArrayData(regexes, types.String),
					},
				)
				if err != nil {
					return nil, err
				}
				res = append(res, mqlSet)
			}

			if setsRes.NextMarker == nil {
				break
			}
			params.NextMarker = setsRes.NextMarker
		}
		return res, nil
	})
}

func (a *mqlAwsWafAclLoggingConfiguration) id() (string, error) {
	return a.Arn.Data, nil
}

// newEmptyWafLoggingConfiguration reports a web ACL that logs nowhere. Reading
// that as a resource with no destinations rather than as a null keeps the
// negative answer assertable: a null logDestinationConfigs would make a check
// for "this ACL logs somewhere" pass without having established anything.
func newEmptyWafLoggingConfiguration(runtime *plugin.Runtime, aclArn string) (*mqlAwsWafAclLoggingConfiguration, error) {
	res, err := CreateResource(runtime, "aws.waf.acl.loggingConfiguration",
		map[string]*llx.RawData{
			"__id":                     llx.StringData(aclArn),
			"arn":                      llx.StringData(aclArn),
			"logDestinationConfigs":    llx.ArrayData([]any{}, types.String),
			"managedByFirewallManager": llx.BoolData(false),
			"redactedFields":           llx.ArrayData([]any{}, types.String),
			"loggingFilter":            llx.DictData(nil),
			"logScope":                 llx.StringData(""),
			"logType":                  llx.StringData(""),
		},
	)
	if err != nil {
		return nil, err
	}
	return res.(*mqlAwsWafAclLoggingConfiguration), nil
}

func (a *mqlAwsWafAcl) loggingConfiguration() (*mqlAwsWafAclLoggingConfiguration, error) {
	conn := a.MqlRuntime.Connection.(*connection.AwsConnection)

	svc := conn.Wafv2(a.Region.Data)
	ctx := context.Background()

	arnVal := a.Arn.Data
	resp, err := svc.GetLoggingConfiguration(ctx, &wafv2.GetLoggingConfigurationInput{
		ResourceArn: &arnVal,
	})
	if err != nil {
		if _, ok := errors.AsType[*waftypes.WAFNonexistentItemException](err); !ok {
			return nil, err
		}
		log.Debug().Str("acl", arnVal).Msg("no logging configuration found for web ACL")
		return newEmptyWafLoggingConfiguration(a.MqlRuntime, arnVal)
	}

	if resp.LoggingConfiguration == nil {
		// A 200 with no configuration in it means the same thing as the
		// exception above, and WAF is not consistent about which one it sends.
		log.Debug().Str("acl", arnVal).Msg("empty logging configuration returned for web ACL")
		return newEmptyWafLoggingConfiguration(a.MqlRuntime, arnVal)
	}
	logConfig := resp.LoggingConfiguration
	destinations := convert.SliceAnyToInterface(logConfig.LogDestinationConfigs)

	redactedFields := []any{}
	for _, field := range logConfig.RedactedFields {
		if field.SingleHeader != nil {
			redactedFields = append(redactedFields, "SingleHeader:"+convert.ToValue(field.SingleHeader.Name))
		} else if field.UriPath != nil {
			redactedFields = append(redactedFields, "UriPath")
		} else if field.QueryString != nil {
			redactedFields = append(redactedFields, "QueryString")
		} else if field.Method != nil {
			redactedFields = append(redactedFields, "Method")
		}
	}

	res, err := CreateResource(a.MqlRuntime, "aws.waf.acl.loggingConfiguration",
		map[string]*llx.RawData{
			"__id":                     llx.StringData(arnVal),
			"arn":                      llx.StringData(arnVal),
			"logDestinationConfigs":    llx.ArrayData(destinations, types.String),
			"managedByFirewallManager": llx.BoolData(logConfig.ManagedByFirewallManager),
			"redactedFields":           llx.ArrayData(redactedFields, types.String),
			"loggingFilter":            llx.DictData(wafLoggingFilterToDict(logConfig.LoggingFilter)),
			"logScope":                 llx.StringData(string(logConfig.LogScope)),
			"logType":                  llx.StringData(string(logConfig.LogType)),
		},
	)
	if err != nil {
		return nil, err
	}
	return res.(*mqlAwsWafAclLoggingConfiguration), nil
}

func (a *mqlAwsWafAcl) associatedResources() ([]any, error) {
	conn := a.MqlRuntime.Connection.(*connection.AwsConnection)

	scopeString := a.Scope.Data

	// ListResourcesForWebACL only supports REGIONAL scope ACLs.
	// CLOUDFRONT ACLs are associated via CloudFront distributions, not this API.
	if scopeString == wafScopeCloudfront {
		return []any{}, nil
	}

	svc := conn.Wafv2(a.Region.Data)
	ctx := context.Background()

	arnVal := a.Arn.Data

	// ListResourcesForWebACL without a ResourceType only returns ALBs for regional ACLs.
	// Iterate over all regional resource types to get the full set of associated resources.
	var allArns []any
	for _, rt := range wafRegionalResourceTypes {
		resp, err := svc.ListResourcesForWebACL(ctx, &wafv2.ListResourcesForWebACLInput{
			WebACLArn:    &arnVal,
			ResourceType: rt,
		})
		if err != nil {
			log.Warn().Str("acl", arnVal).Str("resourceType", string(rt)).Err(err).Msg("could not list resources for web ACL")
			continue
		}
		allArns = append(allArns, convert.SliceAnyToInterface(resp.ResourceArns)...)
	}

	return allArns, nil
}

// wafCloudfrontOnlyResourceTypes can only be associated with CLOUDFRONT-scope
// web ACLs. ListResourcesForWebACL rejects them for a REGIONAL ACL with
// WAFInvalidParameterException.
var wafCloudfrontOnlyResourceTypes = map[waftypes.ResourceType]bool{
	waftypes.ResourceTypeAmplifyGen3: true,
}

// wafRegionalResourceTypes are the resource types a REGIONAL web ACL can be
// associated with.
var wafRegionalResourceTypes = func() []waftypes.ResourceType {
	res := []waftypes.ResourceType{}
	for _, rt := range waftypes.ResourceType("").Values() {
		if !wafCloudfrontOnlyResourceTypes[rt] {
			res = append(res, rt)
		}
	}
	return res
}()

// associatedLoadBalancers resolves the Application Load Balancers this regional
// web ACL protects to typed resources. CloudFront-scoped ACLs attach through
// distributions rather than this API and so return an empty list.
func (a *mqlAwsWafAcl) associatedLoadBalancers() ([]any, error) {
	if a.Scope.Data == "CLOUDFRONT" {
		return []any{}, nil
	}

	conn := a.MqlRuntime.Connection.(*connection.AwsConnection)
	svc := conn.Wafv2(a.Region.Data)
	arnVal := a.Arn.Data

	resp, err := svc.ListResourcesForWebACL(context.Background(), &wafv2.ListResourcesForWebACLInput{
		WebACLArn:    &arnVal,
		ResourceType: waftypes.ResourceTypeApplicationLoadBalancer,
	})
	if err != nil {
		if Is400AccessDeniedError(err) {
			return []any{}, nil
		}
		return nil, err
	}

	res := []any{}
	for _, lbArn := range resp.ResourceArns {
		mqlLb, err := NewResource(a.MqlRuntime, ResourceAwsElbLoadbalancer,
			map[string]*llx.RawData{"arn": llx.StringData(lbArn)})
		if err != nil {
			return nil, err
		}
		res = append(res, mqlLb)
	}
	return res, nil
}

// webAcl resolves the WAFv2 web ACL protecting an Application Load Balancer.
// Only Application Load Balancers can carry a WAFv2 web ACL, so other load
// balancer types short-circuit to null.
func (a *mqlAwsElbLoadbalancer) webAcl() (*mqlAwsWafAcl, error) {
	elbType := a.GetElbType()
	if elbType.Error != nil {
		return nil, elbType.Error
	}
	if elbType.Data != "application" {
		a.WebAcl.State = plugin.StateIsNull | plugin.StateIsSet
		return nil, nil
	}

	return webAclForResource(a.MqlRuntime, a.Region.Data, a.Arn.Data, "elasticloadbalancing:GetLoadBalancerWebACL", &a.WebAcl)
}

// webAcl resolves the WAFv2 web ACL protecting the user pool.
func (a *mqlAwsCognitoUserPool) webAcl() (*mqlAwsWafAcl, error) {
	return webAclForResource(a.MqlRuntime, a.Region.Data, a.Arn.Data, "cognito-idp:GetWebACLForResource", &a.WebAcl)
}

// webAclForResource resolves the regional web ACL associated with a resource,
// as the answer of field: null when none is. AWS authorizes the read with
// wafv2:GetWebACLForResource and with an action of the resource's own service,
// servicePermission, so a refusal names whichever of the two AWS refused.
func webAclForResource(runtime *plugin.Runtime, region, resourceArn, servicePermission string, field *plugin.TValue[*mqlAwsWafAcl]) (*mqlAwsWafAcl, error) {
	conn := runtime.Connection.(*connection.AwsConnection)
	svc := conn.Wafv2(region)
	resp, err := svc.GetWebACLForResource(context.Background(), &wafv2.GetWebACLForResourceInput{
		ResourceArn: &resourceArn,
	})
	if err != nil {
		if Is400AccessDeniedError(err) {
			permission := "wafv2:GetWebACLForResource"
			if strings.Contains(err.Error(), servicePermission) {
				permission = servicePermission
			}
			return refusedRead(err, permission, field)
		}
		return nil, err
	}
	if resp.WebACL == nil || resp.WebACL.ARN == nil {
		field.State = plugin.StateIsNull | plugin.StateIsSet
		return nil, nil
	}

	// Build the typed web ACL directly from the association response. The web
	// ACL of anything but a CloudFront distribution is REGIONAL scope; setting
	// scope here (rather than resolving through the account-wide aws.waf
	// listing) both avoids a scopeless ListWebACLs call that fails validation
	// and gives the returned ACL the scope its own accessors
	// (associatedLoadBalancers, rules) need.
	acl := resp.WebACL
	mqlAcl, err := CreateResource(runtime, "aws.waf.acl", map[string]*llx.RawData{
		"__id":        llx.StringDataPtr(acl.ARN),
		"id":          llx.StringDataPtr(acl.Id),
		"scope":       llx.StringData(string(waftypes.ScopeRegional)),
		"arn":         llx.StringDataPtr(acl.ARN),
		"name":        llx.StringDataPtr(acl.Name),
		"description": llx.StringDataPtr(acl.Description),
	})
	if err != nil {
		return nil, err
	}
	return mqlAcl.(*mqlAwsWafAcl), nil
}

// parseWafv2WebAclArn splits a WAFv2 web ACL ARN
// (arn:aws:wafv2:<region>:<account>:<regional|global>/webacl/<name>/<id>) into
// the region, scope, name, and id that GetWebACL needs. A global ARN is a
// CLOUDFRONT-scoped ACL.
func parseWafv2WebAclArn(aclArn string) (region, scope, name, id string, err error) {
	parsed, err := arn.Parse(aclArn)
	if err != nil {
		return "", "", "", "", err
	}
	if parsed.Service != "wafv2" {
		return "", "", "", "", fmt.Errorf("not a WAFv2 ARN: %s", aclArn)
	}
	parts := strings.Split(parsed.Resource, "/")
	if len(parts) != 4 || parts[1] != "webacl" || parts[2] == "" || parts[3] == "" {
		return "", "", "", "", fmt.Errorf("not a WAFv2 web ACL ARN: %s", aclArn)
	}
	switch parts[0] {
	case "regional":
		scope = wafScopeRegional
	case "global":
		scope = wafScopeCloudfront
	default:
		return "", "", "", "", fmt.Errorf("unknown WAFv2 web ACL scope %q in %s", parts[0], aclArn)
	}
	return parsed.Region, scope, parts[2], parts[3], nil
}

// initAwsWafAcl resolves a web ACL referenced by ARN. A reference built from
// the ARN alone would leave name, scope, and region unset, and every computed
// field needs them to call GetWebACL.
func initAwsWafAcl(runtime *plugin.Runtime, args map[string]*llx.RawData) (map[string]*llx.RawData, plugin.Resource, error) {
	if len(args) > 2 {
		return args, nil, nil
	}
	if args["arn"] == nil {
		return args, nil, nil
	}
	aclArn, _ := args["arn"].Value.(string)
	if aclArn == "" {
		return args, nil, nil
	}
	if cached, ok := runtime.Resources.Get("aws.waf.acl\x00" + aclArn); ok {
		return args, cached, nil
	}

	region, scope, name, id, err := parseWafv2WebAclArn(aclArn)
	if err != nil {
		return nil, nil, err
	}
	conn := runtime.Connection.(*connection.AwsConnection)
	resp, err := conn.Wafv2(region).GetWebACL(context.Background(), &wafv2.GetWebACLInput{
		Id:    &id,
		Name:  &name,
		Scope: waftypes.Scope(scope),
	})
	if err != nil {
		return nil, nil, err
	}
	if resp.WebACL == nil {
		return nil, nil, fmt.Errorf("aws.waf.acl with arn %q not found", aclArn)
	}
	acl := resp.WebACL
	res, err := CreateResource(runtime, "aws.waf.acl", map[string]*llx.RawData{
		"__id":        llx.StringData(aclArn),
		"id":          llx.StringData(id),
		"scope":       llx.StringData(scope),
		"region":      llx.StringData(region),
		"arn":         llx.StringData(aclArn),
		"name":        llx.StringData(name),
		"description": llx.StringDataPtr(acl.Description),
	})
	if err != nil {
		return nil, nil, err
	}
	mqlAcl := res.(*mqlAwsWafAcl)
	mqlAcl.cachedManagedByFwManager = acl.ManagedByFirewallManager
	mqlAcl.cachedRules = acl.Rules
	mqlAcl.cachedACL = acl
	mqlAcl.fetched = true
	return args, mqlAcl, nil
}
