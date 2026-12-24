// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"context"
	"fmt"
	"net/http"
	"strconv"
	"sync"
	"time"

	"github.com/DataDog/datadog-api-client-go/v2/api/datadogV1"
	"github.com/DataDog/datadog-api-client-go/v2/api/datadogV2"
	"github.com/rs/zerolog/log"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/datadog/connection"
	"go.mondoo.com/mql/types"
)

type mqlDatadogInternal struct {
	ipAllowlistOnce  sync.Once
	ipAllowlistAttrs datadogV2.IPAllowlistAttributes
	ipAllowlistErr   error

	usersOnce sync.Once
	usersList []datadogV2.User
	usersErr  error

	rolesOnce sync.Once
	rolesList []datadogV2.Role
	rolesErr  error

	teamsOnce sync.Once
	teamsList []datadogV2.Team
	teamsErr  error

	dashboardsOnce sync.Once
	dashboardsList []datadogV1.DashboardSummaryDefinition
	dashboardsErr  error

	apiKeysOnce sync.Once
	apiKeysList []datadogV2.PartialAPIKey
	apiKeysErr  error

	appKeysOnce sync.Once
	appKeysList []datadogV2.PartialApplicationKey
	appKeysErr  error

	userIndexOnce sync.Once
	userIndexData *userIndex

	standardPatternsOnce sync.Once
	standardPatternsList []datadogV2.SensitiveDataScannerStandardPatternsResponseItem
	standardPatternsErr  error

	actionConnectionsLock sync.Mutex
	actionConnections     map[string]actionConnectionResult
}

// isForbidden checks if an HTTP response indicates a 403 Forbidden error,
// which typically means the Datadog plan does not include the required feature.
func isForbidden(resp *http.Response) bool {
	return resp != nil && resp.StatusCode == http.StatusForbidden
}

// isRefused reports a 401 or a 403: the target refused the credential.
func isRefused(resp *http.Response) bool {
	return resp != nil && (resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden)
}

func (r *mqlDatadog) id() (string, error) {
	return "datadog", nil
}

func toAnyStrings(s []string) []any {
	r := make([]any, len(s))
	for i, v := range s {
		r[i] = v
	}
	return r
}

func timePtr(t time.Time) *time.Time {
	if t.IsZero() {
		return nil
	}
	return &t
}

func parseTime(s string) *time.Time {
	if s == "" {
		return nil
	}
	t, err := time.Parse(time.RFC3339, s)
	if err != nil {
		return nil
	}
	return &t
}

// epochSecondsToTimePtr converts a Unix timestamp in seconds to a *time.Time,
// returning nil for a zero value (an unset timestamp).
func epochSecondsToTimePtr(sec int64) *time.Time {
	if sec == 0 {
		return nil
	}
	t := time.Unix(sec, 0)
	return &t
}

// epochMillisToTimePtr converts a Unix timestamp in milliseconds to a *time.Time,
// returning nil for a zero value (an unset timestamp). Several Datadog APIs report
// timestamps in milliseconds (RUM applications, security suppressions), so passing
// the raw value to time.Unix (which expects seconds) yields a date far in the future.
func epochMillisToTimePtr(ms int64) *time.Time {
	if ms == 0 {
		return nil
	}
	t := time.UnixMilli(ms)
	return &t
}

// fetchUsers fetches all users once and caches the result, shared by users() and serviceAccounts().
func (r *mqlDatadog) fetchUsers() ([]datadogV2.User, error) {
	r.usersOnce.Do(func() {
		conn := r.MqlRuntime.Connection.(*connection.DatadogConnection)
		api := datadogV2.NewUsersApi(conn.ApiClient())

		pageSize := int64(100)
		items, cancel := api.ListUsersWithPagination(conn.AuthCtx(),
			*datadogV2.NewListUsersOptionalParameters().WithPageSize(pageSize))
		defer cancel()

		for item := range items {
			if item.Error != nil {
				r.usersErr = item.Error
				return
			}
			r.usersList = append(r.usersList, item.Item)
		}
	})
	return r.usersList, r.usersErr
}

// --- Users ---

func (r *mqlDatadog) users() ([]any, error) {
	usersList, err := r.fetchUsers()
	if err != nil {
		return nil, err
	}

	var all []any
	for _, u := range usersList {
		res, err := CreateResource(r.MqlRuntime, "datadog.user", userArgs(u))
		if err != nil {
			return nil, err
		}
		all = append(all, res)
	}
	return all, nil
}

func (r *mqlDatadogUser) id() (string, error) {
	return "datadog.user/" + r.Id.Data, nil
}

// --- Roles ---

func (r *mqlDatadog) roles() ([]any, error) {
	rolesList, err := r.fetchRoles()
	if err != nil {
		return nil, err
	}

	var all []any
	for _, role := range rolesList {
		res, err := CreateResource(r.MqlRuntime, "datadog.role", roleArgs(role))
		if err != nil {
			return nil, err
		}
		all = append(all, res)
	}
	return all, nil
}

func (r *mqlDatadogRole) id() (string, error) {
	return "datadog.role/" + r.Id.Data, nil
}

// --- Monitors ---

func (r *mqlDatadog) monitors() ([]any, error) {
	conn := r.MqlRuntime.Connection.(*connection.DatadogConnection)
	api := datadogV1.NewMonitorsApi(conn.ApiClient())

	var all []any
	pageSize := int32(100)
	page := int64(0)

	for {
		monitors, httpResp, err := api.ListMonitors(conn.AuthCtx(),
			*datadogV1.NewListMonitorsOptionalParameters().WithPageSize(pageSize).WithPage(page))
		if err != nil {
			if isForbidden(httpResp) {
				log.Warn().Msg("datadog> monitors not available (403 Forbidden)")
				return nil, nil
			}
			return nil, err
		}

		for _, m := range monitors {
			tags := toAnyStrings(m.GetTags())

			creator := ""
			if c, ok := m.GetCreatorOk(); ok && c != nil {
				creator = c.GetEmail()
			}

			priority := int64(0)
			if p, ok := m.GetPriorityOk(); ok && p != nil {
				priority = *p
			}

			notifyNoData := false
			if opts, ok := m.GetOptionsOk(); ok && opts != nil {
				notifyNoData = opts.GetNotifyNoData()
			}

			options := map[string]any{}
			if opts, ok := m.GetOptionsOk(); ok && opts != nil {
				if v, ok := opts.GetRenotifyIntervalOk(); ok && v != nil {
					options["renotifyInterval"] = float64(*v)
				}
				if v, ok := opts.GetTimeoutHOk(); ok && v != nil {
					options["timeoutH"] = float64(*v)
				}
				if v, ok := opts.GetEvaluationDelayOk(); ok && v != nil {
					options["evaluationDelay"] = float64(*v)
				}
				if v, ok := opts.GetNotifyAuditOk(); ok && v != nil {
					options["notifyAudit"] = *v
				}
			}

			res, err := CreateResource(r.MqlRuntime, "datadog.monitor", map[string]*llx.RawData{
				"id":           llx.IntData(m.GetId()),
				"name":         llx.StringData(m.GetName()),
				"type":         llx.StringData(string(m.GetType())),
				"query":        llx.StringData(m.GetQuery()),
				"message":      llx.StringData(m.GetMessage()),
				"overallState": llx.StringData(string(m.GetOverallState())),
				"tags":         llx.ArrayData(tags, types.String),
				"priority":     llx.IntData(priority),
				"created":      llx.TimeDataPtr(timePtr(m.GetCreated())),
				"modified":     llx.TimeDataPtr(timePtr(m.GetModified())),
				"notifyNoData": llx.BoolData(notifyNoData),
				"options":      llx.DictData(options),
			})
			if err != nil {
				return nil, err
			}
			res.(*mqlDatadogMonitor).cacheCreator = creator
			all = append(all, res)
		}

		if len(monitors) < int(pageSize) {
			break
		}
		page++
	}
	return all, nil
}

func (r *mqlDatadogMonitor) id() (string, error) {
	return "datadog.monitor/" + strconv.FormatInt(r.Id.Data, 10), nil
}

// --- Dashboards ---

func (r *mqlDatadog) dashboards() ([]any, error) {
	dashboards, err := r.fetchDashboards()
	if err != nil {
		return nil, err
	}

	var all []any
	for _, d := range dashboards {
		res, err := newDashboard(r.MqlRuntime, d)
		if err != nil {
			return nil, err
		}
		all = append(all, res)
	}
	return all, nil
}

func (r *mqlDatadogDashboard) id() (string, error) {
	return "datadog.dashboard/" + r.Id.Data, nil
}

// --- Synthetics Tests ---

func (r *mqlDatadog) syntheticsTests() ([]any, error) {
	conn := r.MqlRuntime.Connection.(*connection.DatadogConnection)
	api := datadogV1.NewSyntheticsApi(conn.ApiClient())

	tests, httpResp, err := listSyntheticsTests(conn.AuthCtx(), api)
	if err != nil {
		if isForbidden(httpResp) {
			log.Warn().Msg("datadog> synthetics tests not available (403 Forbidden)")
			return nil, nil
		}
		return nil, err
	}

	var all []any
	for _, t := range tests {
		tags := toAnyStrings(t.GetTags())
		locations := toAnyStrings(t.GetLocations())

		creator := ""
		if c, ok := t.GetCreatorOk(); ok && c != nil {
			creator = c.GetEmail()
		}

		options := map[string]any{}
		if opts, ok := t.GetOptionsOk(); ok && opts != nil {
			if v, ok := opts.GetTickEveryOk(); ok {
				options["tickEvery"] = float64(*v)
			}
			if v, ok := opts.GetFollowRedirectsOk(); ok {
				options["followRedirects"] = *v
			}
			if v, ok := opts.GetMinFailureDurationOk(); ok {
				options["minFailureDuration"] = float64(*v)
			}
		}

		res, err := CreateResource(r.MqlRuntime, "datadog.syntheticsTest", map[string]*llx.RawData{
			"publicId":  llx.StringData(t.GetPublicId()),
			"name":      llx.StringData(t.GetName()),
			"type":      llx.StringData(string(t.GetType())),
			"subtype":   llx.StringData(string(t.GetSubtype())),
			"status":    llx.StringData(string(t.GetStatus())),
			"message":   llx.StringData(t.GetMessage()),
			"tags":      llx.ArrayData(tags, types.String),
			"locations": llx.ArrayData(locations, types.String),
			"monitorId": llx.IntData(t.GetMonitorId()),
			"config":    llx.DictData(syntheticsTestConfig(t)),
			"options":   llx.DictData(options),
		})
		if err != nil {
			return nil, err
		}
		res.(*mqlDatadogSyntheticsTest).cacheCreator = creator
		all = append(all, res)
	}
	return all, nil
}

const syntheticsTestPageSize = int64(100)

type syntheticsTestLister interface {
	ListTests(ctx context.Context, o ...datadogV1.ListTestsOptionalParameters) (datadogV1.SyntheticsListTestsResponse, *http.Response, error)
}

// listSyntheticsTests walks every page of synthetics tests. The response is
// returned with an error so the caller can classify a refusal.
func listSyntheticsTests(ctx context.Context, api syntheticsTestLister) ([]datadogV1.SyntheticsTestDetailsWithoutSteps, *http.Response, error) {
	return walkPagedList("synthetics tests", syntheticsTestPageSize,
		func(t datadogV1.SyntheticsTestDetailsWithoutSteps) string { return t.GetPublicId() },
		func(page int64) ([]datadogV1.SyntheticsTestDetailsWithoutSteps, int64, *http.Response, error) {
			resp, httpResp, err := api.ListTests(ctx,
				*datadogV1.NewListTestsOptionalParameters().
					WithPageSize(syntheticsTestPageSize).
					WithPageNumber(page))
			if err != nil {
				return nil, 0, httpResp, err
			}
			return resp.GetTests(), 0, httpResp, nil
		})
}

// syntheticsTestConfig reads the target of a test's request. HTTP tests set
// method and url; SSL, TCP, DNS, ICMP and gRPC tests set host and port
// instead. Only the keys the request sets are present.
func syntheticsTestConfig(t datadogV1.SyntheticsTestDetailsWithoutSteps) map[string]any {
	config := map[string]any{}
	cfg, ok := t.GetConfigOk()
	if !ok || cfg == nil {
		return config
	}
	req, ok := cfg.GetRequestOk()
	if !ok || req == nil {
		return config
	}
	if v, ok := req.GetMethodOk(); ok {
		config["method"] = *v
	}
	if v, ok := req.GetUrlOk(); ok {
		config["url"] = *v
	}
	if v, ok := req.GetHostOk(); ok {
		config["host"] = *v
	}
	if port, ok := req.GetPortOk(); ok && port != nil {
		if port.SyntheticsTestRequestNumericalPort != nil {
			config["port"] = float64(*port.SyntheticsTestRequestNumericalPort)
		} else if port.SyntheticsTestRequestVariablePort != nil {
			config["port"] = *port.SyntheticsTestRequestVariablePort
		}
	}
	return config
}

func (r *mqlDatadogSyntheticsTest) id() (string, error) {
	return "datadog.syntheticsTest/" + r.PublicId.Data, nil
}

// --- SLOs ---

func (r *mqlDatadog) slos() ([]any, error) {
	conn := r.MqlRuntime.Connection.(*connection.DatadogConnection)
	api := datadogV1.NewServiceLevelObjectivesApi(conn.ApiClient())

	var all []any
	limit := int64(1000)
	offset := int64(0)

	for {
		resp, httpResp, err := api.ListSLOs(conn.AuthCtx(),
			*datadogV1.NewListSLOsOptionalParameters().WithLimit(limit).WithOffset(offset))
		if err != nil {
			if isForbidden(httpResp) {
				log.Warn().Msg("datadog> SLOs not available (403 Forbidden)")
				return nil, nil
			}
			return nil, err
		}

		data := resp.GetData()
		for _, s := range data {
			tags := toAnyStrings(s.GetTags())

			creator := ""
			if c, ok := s.GetCreatorOk(); ok && c != nil {
				creator = c.GetEmail()
			}

			targetThreshold := float64(0)
			warningThreshold := float64(0)
			timeframe := ""
			if thresholds := s.GetThresholds(); len(thresholds) > 0 {
				targetThreshold = thresholds[0].GetTarget()
				if w, ok := thresholds[0].GetWarningOk(); ok && w != nil {
					warningThreshold = *w
				}
				timeframe = string(thresholds[0].GetTimeframe())
			}

			monitorIds := make([]any, len(s.GetMonitorIds()))
			for i, id := range s.GetMonitorIds() {
				monitorIds[i] = id
			}

			res, err := CreateResource(r.MqlRuntime, "datadog.slo", map[string]*llx.RawData{
				"id":               llx.StringData(s.GetId()),
				"name":             llx.StringData(s.GetName()),
				"type":             llx.StringData(string(s.GetType())),
				"description":      llx.StringData(s.GetDescription()),
				"tags":             llx.ArrayData(tags, types.String),
				"targetThreshold":  llx.FloatData(targetThreshold),
				"warningThreshold": llx.FloatData(warningThreshold),
				"timeframe":        llx.StringData(timeframe),
				"createdAt":        llx.TimeDataPtr(epochSecondsToTimePtr(s.GetCreatedAt())),
				"modifiedAt":       llx.TimeDataPtr(epochSecondsToTimePtr(s.GetModifiedAt())),
				"monitorIds":       llx.ArrayData(monitorIds, types.Int),
			})
			if err != nil {
				return nil, err
			}
			res.(*mqlDatadogSlo).cacheCreator = creator
			all = append(all, res)
		}

		if int64(len(data)) < limit {
			break
		}
		offset += limit
	}
	return all, nil
}

func (r *mqlDatadogSlo) id() (string, error) {
	return "datadog.slo/" + r.Id.Data, nil
}

// --- Log Indexes ---

func (r *mqlDatadog) logIndexes() ([]any, error) {
	conn := r.MqlRuntime.Connection.(*connection.DatadogConnection)
	api := datadogV1.NewLogsIndexesApi(conn.ApiClient())

	resp, httpResp, err := api.ListLogIndexes(conn.AuthCtx())
	if err != nil {
		if isForbidden(httpResp) {
			log.Warn().Msg("datadog> log indexes not available (403 Forbidden)")
			return nil, nil
		}
		return nil, err
	}

	var all []any
	for _, idx := range resp.GetIndexes() {
		filterQuery := ""
		if f, ok := idx.GetFilterOk(); ok && f != nil {
			filterQuery = f.GetQuery()
		}

		exclusionFilters := make([]any, len(idx.GetExclusionFilters()))
		for i, ef := range idx.GetExclusionFilters() {
			efMap := map[string]any{
				"name":      ef.GetName(),
				"isEnabled": ef.GetIsEnabled(),
			}
			if f, ok := ef.GetFilterOk(); ok && f != nil {
				efMap["query"] = f.GetQuery()
				efMap["sampleRate"] = f.GetSampleRate()
			}
			exclusionFilters[i] = efMap
		}

		dailyLimit := int64(0)
		if v, ok := idx.GetDailyLimitOk(); ok && v != nil {
			dailyLimit = *v
		}

		warnPct := float64(0)
		if v, ok := idx.GetDailyLimitWarningThresholdPercentageOk(); ok && v != nil {
			warnPct = *v
		}

		numRetention := int64(0)
		if v, ok := idx.GetNumRetentionDaysOk(); ok && v != nil {
			numRetention = *v
		}

		numFlex := int64(0)
		if v, ok := idx.GetNumFlexLogsRetentionDaysOk(); ok && v != nil {
			numFlex = *v
		}

		res, err := CreateResource(r.MqlRuntime, "datadog.logIndex", map[string]*llx.RawData{
			"name":                                 llx.StringData(idx.GetName()),
			"filter":                               llx.StringData(filterQuery),
			"numRetentionDays":                     llx.IntData(numRetention),
			"dailyLimit":                           llx.IntData(dailyLimit),
			"dailyLimitWarningThresholdPercentage": llx.FloatData(warnPct),
			"isRateLimited":                        llx.BoolData(idx.GetIsRateLimited()),
			"numFlexLogsRetentionDays":             llx.IntData(numFlex),
			"exclusionFilters":                     llx.ArrayData(exclusionFilters, types.Dict),
		})
		if err != nil {
			return nil, err
		}
		all = append(all, res)
	}
	return all, nil
}

func (r *mqlDatadogLogIndex) id() (string, error) {
	return "datadog.logIndex/" + r.Name.Data, nil
}

// --- Security Rules ---

func (r *mqlDatadog) securityRules() ([]any, error) {
	conn := r.MqlRuntime.Connection.(*connection.DatadogConnection)
	api := datadogV2.NewSecurityMonitoringApi(conn.ApiClient())

	var all []any
	pageSize := int64(100)
	page := int64(0)

	for {
		resp, httpResp, err := api.ListSecurityMonitoringRules(conn.AuthCtx(),
			*datadogV2.NewListSecurityMonitoringRulesOptionalParameters().WithPageSize(pageSize).WithPageNumber(page))
		if err != nil {
			if isForbidden(httpResp) {
				log.Warn().Msg("datadog> security monitoring rules not available (403 Forbidden). Your Datadog plan may not include Cloud SIEM")
				return nil, nil
			}
			return nil, err
		}

		for _, ruleWrapper := range resp.GetData() {
			// The response is a union type; extract the standard rule if present
			rule := ruleWrapper.SecurityMonitoringStandardRuleResponse
			if rule == nil {
				continue
			}

			queries, err := createSecurityRuleQueries(r.MqlRuntime, rule.GetId(), rule.GetQueries())
			if err != nil {
				return nil, err
			}

			args := securityRuleArgs(*rule)
			args["queries"] = llx.ArrayData(queries, types.Resource("datadog.securityRule.query"))
			res, err := CreateResource(r.MqlRuntime, "datadog.securityRule", args)
			if err != nil {
				return nil, err
			}
			res.(*mqlDatadogSecurityRule).cacheDefaultRuleId = rule.GetDefaultRuleId()
			all = append(all, res)
		}

		if int64(len(resp.GetData())) < pageSize {
			break
		}
		page++
	}
	return all, nil
}

func (r *mqlDatadogSecurityRule) id() (string, error) {
	return "datadog.securityRule/" + r.Id.Data, nil
}

type mqlDatadogSecurityRuleInternal struct {
	cacheDefaultRuleId string
}

// securityRuleArgs maps a standard detection rule, except for its queries.
func securityRuleArgs(rule datadogV2.SecurityMonitoringStandardRuleResponse) map[string]*llx.RawData {
	cases := make([]any, len(rule.GetCases()))
	for i, c := range rule.GetCases() {
		cases[i] = map[string]any{
			"name":      c.GetName(),
			"status":    string(c.GetStatus()),
			"condition": c.GetCondition(),
		}
	}

	filters := make([]any, len(rule.GetFilters()))
	for i, f := range rule.GetFilters() {
		filters[i] = map[string]any{
			"query":  f.GetQuery(),
			"action": string(f.GetAction()),
		}
	}

	options := map[string]any{}
	if opts, ok := rule.GetOptionsOk(); ok && opts != nil {
		options["detectionMethod"] = string(opts.GetDetectionMethod())
		if v, ok := opts.GetEvaluationWindowOk(); ok {
			options["evaluationWindow"] = float64(*v)
		}
		if v, ok := opts.GetKeepAliveOk(); ok {
			options["keepAlive"] = float64(*v)
		}
		if v, ok := opts.GetMaxSignalDurationOk(); ok {
			options["maxSignalDuration"] = float64(*v)
		}
	}

	return map[string]*llx.RawData{
		"id":                         llx.StringData(rule.GetId()),
		"name":                       llx.StringData(rule.GetName()),
		"type":                       llx.StringData(string(rule.GetType())),
		"message":                    llx.StringData(rule.GetMessage()),
		"isEnabled":                  llx.BoolData(rule.GetIsEnabled()),
		"hasExtendedTitle":           llx.BoolData(rule.GetHasExtendedTitle()),
		"tags":                       llx.ArrayData(toAnyStrings(rule.GetTags()), types.String),
		"isDefault":                  llx.BoolData(rule.GetIsDefault()),
		"isDeleted":                  llx.BoolData(rule.GetIsDeleted()),
		"createdAt":                  llx.TimeDataPtr(timePtr(time.UnixMilli(rule.GetCreatedAt()))),
		"updatedAt":                  llx.TimeDataPtr(timePtr(time.UnixMilli(rule.GetUpdatedAt()))),
		"cases":                      llx.ArrayData(cases, types.Dict),
		"filters":                    llx.ArrayData(filters, types.Dict),
		"options":                    llx.DictData(options),
		"defaultTags":                llx.ArrayData(toAnyStrings(rule.DefaultTags), types.String),
		"dependencies":               llx.ArrayData(toAnyStrings(rule.Dependencies), types.String),
		"findingType":                llx.StringDataPtr(rule.FindingType),
		"bitsSecurityAnalystEnabled": llx.BoolDataPtr(rule.IsBitsSecurityAnalystEnabled),
	}
}

// defaultRule resolves the rule's default rule against the already-listed
// rules rather than fetching it.
func (r *mqlDatadogSecurityRule) defaultRule() (*mqlDatadogSecurityRule, error) {
	if r.cacheDefaultRuleId == "" || r.cacheDefaultRuleId == r.Id.Data {
		r.DefaultRule.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	root, err := datadogRoot(r.MqlRuntime)
	if err != nil {
		return nil, err
	}
	rules := root.GetSecurityRules()
	if rules.Error != nil {
		return nil, rules.Error
	}
	for _, item := range rules.Data {
		if rule, ok := item.(*mqlDatadogSecurityRule); ok && rule.Id.Data == r.cacheDefaultRuleId {
			return rule, nil
		}
	}
	r.DefaultRule.State = plugin.StateIsSet | plugin.StateIsNull
	return nil, nil
}

// securityRuleQueryArgs maps one query of a detection rule. Queries are named
// only optionally, so position within the rule is what keys them.
func securityRuleQueryArgs(ruleId string, i int, q datadogV2.SecurityMonitoringStandardRuleQuery) map[string]*llx.RawData {
	var dataSource, aggregation *string
	if q.DataSource != nil {
		v := string(*q.DataSource)
		dataSource = &v
	}
	if q.Aggregation != nil {
		v := string(*q.Aggregation)
		aggregation = &v
	}
	versions := make(map[string]any, len(q.DatasetVersions))
	for k, v := range q.DatasetVersions {
		versions[k] = v
	}
	return map[string]*llx.RawData{
		"__id":            llx.StringData(fmt.Sprintf("datadog.securityRule/%s/query/%d", ruleId, i)),
		"name":            llx.StringDataPtr(q.Name),
		"query":           llx.StringDataPtr(q.Query),
		"queryLanguage":   llx.StringDataPtr(q.QueryLanguage),
		"dataSource":      llx.StringDataPtr(dataSource),
		"aggregation":     llx.StringDataPtr(aggregation),
		"groupByFields":   llx.ArrayData(toAnyStrings(q.GroupByFields), types.String),
		"distinctFields":  llx.ArrayData(toAnyStrings(q.DistinctFields), types.String),
		"datasetIds":      llx.ArrayData(toAnyStrings(q.DatasetIds), types.String),
		"datasetVersions": llx.MapData(versions, types.Int),
		"indexes":         llx.ArrayData(toAnyStrings(q.Indexes), types.String),
	}
}

func createSecurityRuleQueries(runtime *plugin.Runtime, ruleId string, queries []datadogV2.SecurityMonitoringStandardRuleQuery) ([]any, error) {
	out := make([]any, 0, len(queries))
	for i, q := range queries {
		res, err := CreateResource(runtime, "datadog.securityRule.query", securityRuleQueryArgs(ruleId, i, q))
		if err != nil {
			return nil, err
		}
		out = append(out, res)
	}
	return out, nil
}

// --- Downtimes ---

func (r *mqlDatadog) downtimes() ([]any, error) {
	conn := r.MqlRuntime.Connection.(*connection.DatadogConnection)
	api := datadogV2.NewDowntimesApi(conn.ApiClient())

	var all []any
	items, cancel := api.ListDowntimesWithPagination(conn.AuthCtx())
	defer cancel()

	for item := range items {
		if item.Error != nil {
			return nil, item.Error
		}
		d := item.Item
		attrs := d.GetAttributes()

		notifyEndStates := make([]any, 0)
		for _, v := range attrs.GetNotifyEndStates() {
			notifyEndStates = append(notifyEndStates, string(v))
		}

		notifyEndTypes := make([]any, 0)
		for _, v := range attrs.GetNotifyEndTypes() {
			notifyEndTypes = append(notifyEndTypes, string(v))
		}

		monitorId := map[string]any{}
		if mi, ok := attrs.GetMonitorIdentifierOk(); ok && mi != nil {
			if mid := mi.DowntimeMonitorIdentifierId; mid != nil {
				monitorId["monitorId"] = float64(mid.GetMonitorId())
			}
			if mtags := mi.DowntimeMonitorIdentifierTags; mtags != nil {
				monitorId["monitorTags"] = mtags.GetMonitorTags()
			}
		}

		schedule := map[string]any{}
		if sched, ok := attrs.GetScheduleOk(); ok && sched != nil {
			if rrule := sched.DowntimeScheduleRecurrencesResponse; rrule != nil {
				schedule["timezone"] = rrule.GetTimezone()
			}
			if oneTime := sched.DowntimeScheduleOneTimeResponse; oneTime != nil {
				if s, ok := oneTime.GetStartOk(); ok && s != nil {
					schedule["start"] = s.Format(time.RFC3339)
				}
				if e, ok := oneTime.GetEndOk(); ok && e != nil {
					schedule["end"] = (*e).Format(time.RFC3339)
				}
			}
		}

		scope := attrs.GetScope()

		var canceledAt *time.Time
		if t, ok := attrs.GetCanceledOk(); ok && t != nil {
			v := *t
			if !v.IsZero() {
				canceledAt = &v
			}
		}

		res, err := CreateResource(r.MqlRuntime, "datadog.downtime", map[string]*llx.RawData{
			"id":                            llx.StringData(d.GetId()),
			"displayTimezone":               llx.StringData(attrs.GetDisplayTimezone()),
			"message":                       llx.StringData(attrs.GetMessage()),
			"muteFirstRecoveryNotification": llx.BoolData(attrs.GetMuteFirstRecoveryNotification()),
			"notifyEndStates":               llx.ArrayData(notifyEndStates, types.String),
			"notifyEndTypes":                llx.ArrayData(notifyEndTypes, types.String),
			"status":                        llx.StringData(string(attrs.GetStatus())),
			"monitorIdentifier":             llx.DictData(monitorId),
			"schedule":                      llx.DictData(schedule),
			"scope":                         llx.StringData(scope),
			"createdAt":                     llx.TimeDataPtr(timePtr(attrs.GetCreated())),
			"modifiedAt":                    llx.TimeDataPtr(timePtr(attrs.GetModified())),
			"canceledAt":                    llx.TimeDataPtr(canceledAt),
		})
		if err != nil {
			return nil, err
		}
		all = append(all, res)
	}
	return all, nil
}

func (r *mqlDatadogDowntime) id() (string, error) {
	return "datadog.downtime/" + r.Id.Data, nil
}

// --- API Keys ---

func (r *mqlDatadog) apiKeys() ([]any, error) {
	keys, err := r.fetchApiKeys()
	if err != nil {
		return nil, err
	}

	var all []any
	for _, k := range keys {
		attrs := k.GetAttributes()
		res, err := CreateResource(r.MqlRuntime, "datadog.apiKey", map[string]*llx.RawData{
			"id":                      llx.StringData(k.GetId()),
			"name":                    llx.StringData(attrs.GetName()),
			"createdAt":               llx.TimeDataPtr(parseTime(attrs.GetCreatedAt())),
			"modifiedAt":              llx.TimeDataPtr(parseTime(attrs.GetModifiedAt())),
			"last4":                   llx.StringData(attrs.GetLast4()),
			"lastUsedAt":              llx.TimeDataPtr(timePtr(attrs.GetDateLastUsed())),
			"category":                llx.StringData(attrs.GetCategory()),
			"remoteConfigReadEnabled": llx.BoolData(attrs.GetRemoteConfigReadEnabled()),
			// Absent on the wire reads as null, not as a key that cannot enroll.
			"privateActionRunnerEnrollEnabled": llx.BoolDataPtr(attrs.PrivateActionRunnerEnrollEnabled),
		})
		if err != nil {
			return nil, err
		}
		all = append(all, res)
	}
	return all, nil
}

func (r *mqlDatadogApiKey) id() (string, error) {
	return "datadog.apiKey/" + r.Id.Data, nil
}

// --- Application Keys ---

func (r *mqlDatadog) applicationKeys() ([]any, error) {
	keys, err := r.fetchApplicationKeys()
	if err != nil {
		return nil, err
	}

	var all []any
	for _, k := range keys {
		attrs := k.GetAttributes()
		scopes := toAnyStrings(attrs.GetScopes())

		res, err := CreateResource(r.MqlRuntime, "datadog.applicationKey", map[string]*llx.RawData{
			"id":         llx.StringData(k.GetId()),
			"name":       llx.StringData(attrs.GetName()),
			"createdAt":  llx.TimeDataPtr(parseTime(attrs.GetCreatedAt())),
			"last4":      llx.StringData(attrs.GetLast4()),
			"scopes":     llx.ArrayData(scopes, types.String),
			"lastUsedAt": llx.TimeDataPtr(parseTime(attrs.GetLastUsedAt())),
		})
		if err != nil {
			return nil, err
		}
		all = append(all, res)
	}
	return all, nil
}

func (r *mqlDatadogApplicationKey) id() (string, error) {
	return "datadog.applicationKey/" + r.Id.Data, nil
}

// --- IP Allowlist ---

func (r *mqlDatadog) fetchIPAllowlist() (datadogV2.IPAllowlistAttributes, error) {
	r.ipAllowlistOnce.Do(func() {
		conn := r.MqlRuntime.Connection.(*connection.DatadogConnection)
		api := datadogV2.NewIPAllowlistApi(conn.ApiClient())

		resp, httpResp, err := api.GetIPAllowlist(conn.AuthCtx())
		if err != nil {
			if isForbidden(httpResp) {
				log.Warn().Msg("datadog> IP allowlist not available (403 Forbidden)")
				return
			}
			r.ipAllowlistErr = err
			return
		}

		data := resp.GetData()
		r.ipAllowlistAttrs = data.GetAttributes()
	})
	return r.ipAllowlistAttrs, r.ipAllowlistErr
}

func (r *mqlDatadog) ipAllowlistEnabled() (bool, error) {
	attrs, err := r.fetchIPAllowlist()
	if err != nil {
		return false, err
	}
	return attrs.GetEnabled(), nil
}

func (r *mqlDatadog) ipAllowlistEntries() ([]any, error) {
	attrs, err := r.fetchIPAllowlist()
	if err != nil {
		return nil, err
	}

	var all []any
	for _, entry := range attrs.GetEntries() {
		entryData := entry.GetData()
		entryAttrs := entryData.GetAttributes()
		all = append(all, map[string]any{
			"cidrBlock":  entryAttrs.GetCidrBlock(),
			"note":       entryAttrs.GetNote(),
			"createdAt":  entryAttrs.GetCreatedAt().Format(time.RFC3339),
			"modifiedAt": entryAttrs.GetModifiedAt().Format(time.RFC3339),
		})
	}
	return all, nil
}

// --- AWS Integrations ---

func (r *mqlDatadog) integrationAwsAccounts() ([]any, error) {
	conn := r.MqlRuntime.Connection.(*connection.DatadogConnection)
	api := datadogV2.NewAWSIntegrationApi(conn.ApiClient())

	resp, httpResp, err := api.ListAWSAccounts(conn.AuthCtx())
	if err != nil {
		if isForbidden(httpResp) {
			log.Warn().Msg("datadog> AWS integrations not available (403 Forbidden)")
			return nil, nil
		}
		return nil, err
	}

	var all []any
	for _, acct := range resp.GetData() {
		attrs := acct.GetAttributes()

		accountTags := toAnyStrings(attrs.GetAccountTags())

		metricsEnabled := false
		if mc, ok := attrs.GetMetricsConfigOk(); ok && mc != nil {
			metricsEnabled = mc.GetEnabled()
		}

		resourceCollectionEnabled := false
		if rc, ok := attrs.GetResourcesConfigOk(); ok && rc != nil {
			resourceCollectionEnabled = rc.GetCloudSecurityPostureManagementCollection()
		}

		logsEnabled := false
		if lc, ok := attrs.GetLogsConfigOk(); ok && lc != nil {
			if lf, ok := lc.GetLambdaForwarderOk(); ok && lf != nil {
				logsEnabled = len(lf.GetLambdas()) > 0
			}
		}

		// Extract auth config role name
		roleName := ""
		if ac, ok := attrs.GetAuthConfigOk(); ok && ac != nil {
			if arn := ac.AWSAuthConfigRole; arn != nil {
				roleName = arn.GetRoleName()
			}
		}

		// Extract metrics tag filters as filter tags
		var filterTags []any
		if mc, ok := attrs.GetMetricsConfigOk(); ok && mc != nil {
			for _, tf := range mc.GetTagFilters() {
				for _, tag := range tf.GetTags() {
					filterTags = append(filterTags, tag)
				}
			}
		}
		if filterTags == nil {
			filterTags = []any{}
		}

		// The v2 API models region selection as either "include all" or an
		// explicit "include only" list; expose the latter. It has no notion of
		// excluded regions, so excludedRegions stays empty (retained for
		// backward-compat with the v1-era schema).
		includedRegions := []any{}
		if ar, ok := attrs.GetAwsRegionsOk(); ok && ar != nil && ar.AWSRegionsIncludeOnly != nil {
			includedRegions = toAnyStrings(ar.AWSRegionsIncludeOnly.GetIncludeOnly())
		}

		var serviceQuotas *bool
		var resourceTypeTagFilters []datadogV2.AWSResourceTypeTagFilter
		if mc, ok := attrs.GetMetricsConfigOk(); ok && mc != nil {
			serviceQuotas = mc.CollectServiceQuotas
			resourceTypeTagFilters = mc.GetResourceTypeTagFilters()
		}
		tagFilters, err := createAwsResourceTypeTagFilters(r.MqlRuntime, attrs.GetAwsAccountId(), resourceTypeTagFilters)
		if err != nil {
			return nil, err
		}

		res, err := CreateResource(r.MqlRuntime, "datadog.integration.aws", map[string]*llx.RawData{
			"serviceQuotasCollectionEnabled": llx.BoolDataPtr(serviceQuotas),
			"resourceTypeTagFilters":         llx.ArrayData(tagFilters, types.Resource("datadog.integration.aws.resourceTypeTagFilter")),
			"accountId":                      llx.StringData(attrs.GetAwsAccountId()),
			"roleName":                       llx.StringData(roleName),
			"metricsEnabled":                 llx.BoolData(metricsEnabled),
			"resourceCollectionEnabled":      llx.BoolData(resourceCollectionEnabled),
			"logsEnabled":                    llx.BoolData(logsEnabled),
			"filterTags":                     llx.ArrayData(filterTags, types.String),
			"hostTags":                       llx.ArrayData([]any{}, types.String),
			"accountTags":                    llx.ArrayData(accountTags, types.String),
			"excludedRegions":                llx.ArrayData([]any{}, types.String),
			"includedRegions":                llx.ArrayData(includedRegions, types.String),
		})
		if err != nil {
			return nil, err
		}
		all = append(all, res)
	}
	return all, nil
}

func (r *mqlDatadogIntegrationAws) id() (string, error) {
	return "datadog.integration.aws/" + r.AccountId.Data, nil
}

// awsResourceTypeTagFilterArgs maps one resource type tag filter. The filters
// carry no identifier, so position within the account separates them.
func awsResourceTypeTagFilterArgs(accountId string, i int, f datadogV2.AWSResourceTypeTagFilter) map[string]*llx.RawData {
	return map[string]*llx.RawData{
		"__id":          llx.StringData(fmt.Sprintf("datadog.integration.aws/%s/resourceTypeTagFilter/%d", accountId, i)),
		"expression":    llx.StringData(f.GetExpression()),
		"service":       llx.StringDataPtr(f.Service),
		"resourceTypes": llx.ArrayData(toAnyStrings(f.GetResourceTypes()), types.String),
		"custom":        llx.BoolDataPtr(f.Custom),
	}
}

func createAwsResourceTypeTagFilters(runtime *plugin.Runtime, accountId string, filters []datadogV2.AWSResourceTypeTagFilter) ([]any, error) {
	out := make([]any, 0, len(filters))
	for i, f := range filters {
		res, err := CreateResource(runtime, "datadog.integration.aws.resourceTypeTagFilter", awsResourceTypeTagFilterArgs(accountId, i, f))
		if err != nil {
			return nil, err
		}
		out = append(out, res)
	}
	return out, nil
}

// --- Teams ---

func (r *mqlDatadog) teams() ([]any, error) {
	teamsList, err := r.fetchTeams()
	if err != nil {
		return nil, err
	}

	var all []any
	for _, t := range teamsList {
		res, err := CreateResource(r.MqlRuntime, "datadog.team", teamArgs(t))
		if err != nil {
			return nil, err
		}
		all = append(all, res)
	}
	return all, nil
}

func (r *mqlDatadogTeam) id() (string, error) {
	return "datadog.team/" + r.Id.Data, nil
}
