// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/anthropics/anthropic-sdk-go/v2"
	"github.com/anthropics/anthropic-sdk-go/v2/packages/pagination"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
)

// analyticsUsageGroupBy and analyticsCostGroupBy are the dimensions the
// analytics entries are broken out by. The API returns a dimension as null
// unless the request groups by it, and accepts at most five.
var (
	analyticsUsageGroupBy = []anthropic.BetaAnalyticsUsageGroupBy{
		anthropic.BetaAnalyticsUsageGroupByProduct,
		anthropic.BetaAnalyticsUsageGroupByModel,
		anthropic.BetaAnalyticsUsageGroupByWorkspaceID,
		anthropic.BetaAnalyticsUsageGroupByAgentID,
	}
	analyticsCostGroupBy = []anthropic.BetaAnalyticsCostGroupBy{
		anthropic.BetaAnalyticsCostGroupByProduct,
		anthropic.BetaAnalyticsCostGroupByModel,
		anthropic.BetaAnalyticsCostGroupByWorkspaceID,
		anthropic.BetaAnalyticsCostGroupByAgentID,
	}
)

// analyticsWindowStart is midnight UTC seven days before now, the same window
// the usage report covers. Without a time bucket width each row aggregates
// the window up to now.
func analyticsWindowStart(now time.Time) time.Time {
	d := now.UTC().AddDate(0, 0, -7)
	return time.Date(d.Year(), d.Month(), d.Day(), 0, 0, 0, 0, time.UTC)
}

// classifyAnalyticsError maps a refused analytics call to its ADR 046 kind.
// The analytics endpoints answer an organization with HIPAA readiness enabled
// with a 400 that has no error code of its own, only a message naming HIPAA;
// for that organization the report does not apply.
func classifyAnalyticsError(err error) error {
	var apiErr *anthropic.Error
	if errors.As(err, &apiErr) && apiErr.StatusCode == http.StatusBadRequest &&
		strings.Contains(strings.ToLower(apiErr.RawJSON()), "hipaa") {
		return llx.NotApplicable(err)
	}
	return classifyAdminError(err, endpointUnavailable)
}

// collectReportPages walks an analytics report listing to its end, with the
// same guards against a repeated cursor and a runaway walk as
// collectCursorPages.
func collectReportPages[T any](page *pagination.ReportPageCursor[T], err error) ([]T, error) {
	if err != nil {
		return nil, err
	}
	all := []T{}
	seen := map[string]bool{}
	for pages := 1; page != nil; pages++ {
		all = append(all, page.Data...)
		next := page.NextPage
		if next == "" || len(page.Data) == 0 || (page.JSON.HasMore.Valid() && !page.HasMore) {
			break
		}
		if seen[next] {
			return nil, llx.MalformedData(fmt.Errorf("pagination cursor %q was returned twice", next))
		}
		if pages >= maxAdminPages {
			return nil, fmt.Errorf("stopped after %d pages without reaching the end of the report", maxAdminPages)
		}
		seen[next] = true
		page, err = page.GetNextPage()
		if err != nil {
			return nil, err
		}
	}
	return all, nil
}

// analyticsEntryID keys an analytics row by the scope it was read for (the
// organization or one RBAC group), its window start and every grouped
// dimension. A null dimension reads as the empty string, which no real value
// equals.
func analyticsEntryID(kind, scope string, startingAt time.Time, product, model, workspaceID, agentID string) string {
	return kind + "/" + scope + "/" + startingAt.UTC().Format(time.RFC3339) + "/" + product + "/" + model + "/" + workspaceID + "/" + agentID
}

// nullableRequests reads a request count, which the API sends as null when it
// has no count for the row.
func nullableRequests(valid bool, n int64) *llx.RawData {
	if !valid {
		return llx.NilData
	}
	return llx.IntData(n)
}

type analyticsRefs struct {
	cacheWorkspaceID string
	cacheAgentID     string
	cacheRbacGroupID string
}

// claude.organization.analyticsUsageEntry

type mqlClaudeOrganizationAnalyticsUsageEntryInternal struct {
	analyticsRefs
}

func analyticsUsageArgs(scope string, item anthropic.BetaAnalyticsUsageItem) map[string]*llx.RawData {
	g, u := item.Group, item.Usage
	return map[string]*llx.RawData{
		"__id":                       llx.StringData(analyticsEntryID("usage", scope, item.StartingAt, g.Product, g.Model, g.WorkspaceID, g.AgentID)),
		"startingAt":                 llx.TimeDataPtr(nullableTime(item.StartingAt)),
		"endingAt":                   llx.TimeDataPtr(nullableTime(item.EndingAt)),
		"product":                    llx.StringDataPtr(nullableString(g.Product)),
		"model":                      llx.StringDataPtr(nullableString(g.Model)),
		"uncachedInputTokens":        llx.IntData(u.UncachedInputTokens),
		"cacheReadInputTokens":       llx.IntData(u.CacheReadInputTokens),
		"cacheCreation5mInputTokens": llx.IntData(u.CacheCreation.Ephemeral5mInputTokens),
		"cacheCreation1hInputTokens": llx.IntData(u.CacheCreation.Ephemeral1hInputTokens),
		"outputTokens":               llx.IntData(u.OutputTokens),
		"totalTokens":                llx.IntData(u.TotalTokens),
		"requests":                   nullableRequests(u.JSON.Requests.Valid(), u.Requests),
		"webSearchRequests":          llx.IntData(u.ServerToolUse.WebSearchRequests),
	}
}

// listAnalyticsUsage reads the usage analytics for the organization, or for
// one RBAC group when rbacGroupID is set.
func listAnalyticsUsage(runtime *plugin.Runtime, rbacGroupID string) ([]any, error) {
	client, err := adminSDKClient(runtime)
	if err != nil {
		return nil, err
	}
	params := anthropic.BetaOrganizationAnalyticsUsageListParams{
		StartingAt: analyticsWindowStart(time.Now()),
		GroupBy:    analyticsUsageGroupBy,
		Limit:      anthropic.Int(1000),
	}
	scope := "organization"
	if rbacGroupID != "" {
		params.RBACGroupIDs = []string{rbacGroupID}
		scope = rbacGroupID
	}
	items, err := collectReportPages(client.Beta.Organization.Analytics.Usage.List(context.Background(), params))
	if err != nil {
		return nil, classifyAnalyticsError(fmt.Errorf("listing usage analytics: %w", err))
	}

	res := make([]any, 0, len(items))
	for _, item := range items {
		mqlEntry, err := CreateResource(runtime, "claude.organization.analyticsUsageEntry", analyticsUsageArgs(scope, item))
		if err != nil {
			return nil, err
		}
		mqlEntry.(*mqlClaudeOrganizationAnalyticsUsageEntry).analyticsRefs = analyticsRefs{
			cacheWorkspaceID: item.Group.WorkspaceID,
			cacheAgentID:     item.Group.AgentID,
			cacheRbacGroupID: rbacGroupID,
		}
		res = append(res, mqlEntry)
	}
	return res, nil
}

func (r *mqlClaudeOrganization) analyticsUsage() ([]any, error) {
	return listAnalyticsUsage(r.MqlRuntime, "")
}

func (r *mqlClaudeOrganizationRbacGroup) analyticsUsage() ([]any, error) {
	return listAnalyticsUsage(r.MqlRuntime, r.Id.Data)
}

func (r *mqlClaudeOrganizationAnalyticsUsageEntry) workspace() (*mqlClaudeOrganizationWorkspace, error) {
	ws, ok, err := lookupWorkspace(r.MqlRuntime, r.cacheWorkspaceID)
	if err != nil {
		return nil, err
	}
	if !ok {
		r.Workspace.State = plugin.StateIsNull | plugin.StateIsSet
		return nil, nil
	}
	return ws, nil
}

func (r *mqlClaudeOrganizationAnalyticsUsageEntry) agent() (*mqlClaudeAgent, error) {
	agent, ok, err := lookupClaudeChild[*mqlClaudeAgent](r.MqlRuntime, r.cacheAgentID, (*mqlClaude).GetAgents)
	if err != nil {
		return nil, err
	}
	if !ok {
		r.Agent.State = plugin.StateIsNull | plugin.StateIsSet
		return nil, nil
	}
	return agent, nil
}

func (r *mqlClaudeOrganizationAnalyticsUsageEntry) rbacGroup() (*mqlClaudeOrganizationRbacGroup, error) {
	group, ok, err := lookupOrganizationChild[*mqlClaudeOrganizationRbacGroup](
		r.MqlRuntime, r.cacheRbacGroupID, (*mqlClaudeOrganization).GetRbacGroups)
	if err != nil {
		return nil, err
	}
	if !ok {
		r.RbacGroup.State = plugin.StateIsNull | plugin.StateIsSet
		return nil, nil
	}
	return group, nil
}

// claude.organization.analyticsCostEntry

type mqlClaudeOrganizationAnalyticsCostEntryInternal struct {
	analyticsRefs
}

func analyticsCostArgs(scope string, item anthropic.BetaAnalyticsCostItem) map[string]*llx.RawData {
	g, c := item.Group, item.Cost
	return map[string]*llx.RawData{
		"__id":       llx.StringData(analyticsEntryID("cost", scope, item.StartingAt, g.Product, g.Model, g.WorkspaceID, g.AgentID)),
		"startingAt": llx.TimeDataPtr(nullableTime(item.StartingAt)),
		"endingAt":   llx.TimeDataPtr(nullableTime(item.EndingAt)),
		"product":    llx.StringDataPtr(nullableString(g.Product)),
		"model":      llx.StringDataPtr(nullableString(g.Model)),
		"amount":     llx.StringData(c.Amount),
		"listAmount": llx.StringData(c.ListAmount),
		"currency":   llx.StringData(c.Currency),
		"requests":   nullableRequests(c.JSON.Requests.Valid(), c.Requests),
	}
}

// listAnalyticsCost reads the cost analytics for the organization, or for
// one RBAC group when rbacGroupID is set.
func listAnalyticsCost(runtime *plugin.Runtime, rbacGroupID string) ([]any, error) {
	client, err := adminSDKClient(runtime)
	if err != nil {
		return nil, err
	}
	params := anthropic.BetaOrganizationAnalyticsCostListParams{
		StartingAt: analyticsWindowStart(time.Now()),
		GroupBy:    analyticsCostGroupBy,
		Limit:      anthropic.Int(1000),
	}
	scope := "organization"
	if rbacGroupID != "" {
		params.RBACGroupIDs = []string{rbacGroupID}
		scope = rbacGroupID
	}
	items, err := collectReportPages(client.Beta.Organization.Analytics.Cost.List(context.Background(), params))
	if err != nil {
		return nil, classifyAnalyticsError(fmt.Errorf("listing cost analytics: %w", err))
	}

	res := make([]any, 0, len(items))
	for _, item := range items {
		mqlEntry, err := CreateResource(runtime, "claude.organization.analyticsCostEntry", analyticsCostArgs(scope, item))
		if err != nil {
			return nil, err
		}
		mqlEntry.(*mqlClaudeOrganizationAnalyticsCostEntry).analyticsRefs = analyticsRefs{
			cacheWorkspaceID: item.Group.WorkspaceID,
			cacheAgentID:     item.Group.AgentID,
			cacheRbacGroupID: rbacGroupID,
		}
		res = append(res, mqlEntry)
	}
	return res, nil
}

func (r *mqlClaudeOrganization) analyticsCost() ([]any, error) {
	return listAnalyticsCost(r.MqlRuntime, "")
}

func (r *mqlClaudeOrganizationRbacGroup) analyticsCost() ([]any, error) {
	return listAnalyticsCost(r.MqlRuntime, r.Id.Data)
}

func (r *mqlClaudeOrganizationAnalyticsCostEntry) workspace() (*mqlClaudeOrganizationWorkspace, error) {
	ws, ok, err := lookupWorkspace(r.MqlRuntime, r.cacheWorkspaceID)
	if err != nil {
		return nil, err
	}
	if !ok {
		r.Workspace.State = plugin.StateIsNull | plugin.StateIsSet
		return nil, nil
	}
	return ws, nil
}

func (r *mqlClaudeOrganizationAnalyticsCostEntry) agent() (*mqlClaudeAgent, error) {
	agent, ok, err := lookupClaudeChild[*mqlClaudeAgent](r.MqlRuntime, r.cacheAgentID, (*mqlClaude).GetAgents)
	if err != nil {
		return nil, err
	}
	if !ok {
		r.Agent.State = plugin.StateIsNull | plugin.StateIsSet
		return nil, nil
	}
	return agent, nil
}

func (r *mqlClaudeOrganizationAnalyticsCostEntry) rbacGroup() (*mqlClaudeOrganizationRbacGroup, error) {
	group, ok, err := lookupOrganizationChild[*mqlClaudeOrganizationRbacGroup](
		r.MqlRuntime, r.cacheRbacGroupID, (*mqlClaudeOrganization).GetRbacGroups)
	if err != nil {
		return nil, err
	}
	if !ok {
		r.RbacGroup.State = plugin.StateIsNull | plugin.StateIsSet
		return nil, nil
	}
	return group, nil
}

// claude.organization.analyticsProjectEntry

type mqlClaudeOrganizationAnalyticsProjectEntryInternal struct {
	cacheCreatorID   string
	cacheRbacGroupID string
}

// analyticsProjectWindow is the window project activity is summed over: the
// same start as the usage and cost entries, up to midnight UTC today. The
// API takes whole days and treats the end date as exclusive, so the window
// holds the seven complete days before today; activity for today is
// typically published a day later.
func analyticsProjectWindow(now time.Time) (time.Time, time.Time) {
	d := now.UTC()
	return analyticsWindowStart(now), time.Date(d.Year(), d.Month(), d.Day(), 0, 0, 0, 0, time.UTC)
}

func analyticsProjectArgs(scope string, start, end time.Time, item anthropic.BetaAnalyticsSessionProjectActivity) map[string]*llx.RawData {
	return map[string]*llx.RawData{
		"__id":                  llx.StringData("project/" + scope + "/" + start.UTC().Format(time.DateOnly) + "/" + item.ProjectID),
		"startingAt":            llx.TimeData(start),
		"endingAt":              llx.TimeData(end),
		"projectId":             llx.StringData(item.ProjectID),
		"name":                  llx.StringDataPtr(nullableString(item.ProjectName)),
		"status":                llx.StringDataPtr(nullableString(string(item.ProjectStatus))),
		"product":               llx.StringDataPtr(nullableString(item.Product)),
		"createdAt":             llx.TimeDataPtr(nullableTime(item.CreatedAt)),
		"messageCount":          llx.IntData(item.MessageCount),
		"sessionCount":          nullableRequests(item.JSON.DistinctSessionCount.Valid(), item.DistinctSessionCount),
		"userCount":             nullableRequests(item.JSON.DistinctUserCount.Valid(), item.DistinctUserCount),
		"estimatedOverageSpend": llx.StringDataPtr(nullableString(item.EstimatedOverageSpend)),
		"listAmount":            llx.StringDataPtr(nullableString(item.AttributedListPrice)),
		"currency":              llx.StringDataPtr(nullableString(item.Currency)),
	}
}

// listAnalyticsProjects reads the project activity for the organization, or
// for one RBAC group's members when rbacGroupID is set.
func listAnalyticsProjects(runtime *plugin.Runtime, rbacGroupID string) ([]any, error) {
	client, err := adminSDKClient(runtime)
	if err != nil {
		return nil, err
	}
	start, end := analyticsProjectWindow(time.Now())
	params := anthropic.BetaOrganizationAnalyticsProjectListParams{
		StartingDate: anthropic.Time(start),
		EndingDate:   anthropic.Time(end),
		Limit:        anthropic.Int(1000),
	}
	scope := "organization"
	if rbacGroupID != "" {
		params.Filter = []string{"rbac_group_id:" + rbacGroupID}
		scope = rbacGroupID
	}
	items, err := collectCursorPages(client.Beta.Organization.Analytics.Projects.List(context.Background(), params))
	if err != nil {
		return nil, classifyAnalyticsError(fmt.Errorf("listing project analytics: %w", err))
	}

	res := make([]any, 0, len(items))
	for _, item := range items {
		mqlEntry, err := CreateResource(runtime, "claude.organization.analyticsProjectEntry", analyticsProjectArgs(scope, start, end, item))
		if err != nil {
			return nil, err
		}
		entry := mqlEntry.(*mqlClaudeOrganizationAnalyticsProjectEntry)
		entry.cacheCreatorID = item.CreatedBy.UserID
		entry.cacheRbacGroupID = rbacGroupID
		res = append(res, mqlEntry)
	}
	return res, nil
}

func (r *mqlClaudeOrganization) analyticsProjects() ([]any, error) {
	return listAnalyticsProjects(r.MqlRuntime, "")
}

func (r *mqlClaudeOrganizationRbacGroup) analyticsProjects() ([]any, error) {
	return listAnalyticsProjects(r.MqlRuntime, r.Id.Data)
}

func (r *mqlClaudeOrganizationAnalyticsProjectEntry) createdBy() (*mqlClaudeOrganizationMember, error) {
	member, ok, err := lookupMember(r.MqlRuntime, r.cacheCreatorID)
	if err != nil {
		return nil, err
	}
	if !ok {
		r.CreatedBy.State = plugin.StateIsNull | plugin.StateIsSet
		return nil, nil
	}
	return member, nil
}

func (r *mqlClaudeOrganizationAnalyticsProjectEntry) rbacGroup() (*mqlClaudeOrganizationRbacGroup, error) {
	group, ok, err := lookupOrganizationChild[*mqlClaudeOrganizationRbacGroup](
		r.MqlRuntime, r.cacheRbacGroupID, (*mqlClaudeOrganization).GetRbacGroups)
	if err != nil {
		return nil, err
	}
	if !ok {
		r.RbacGroup.State = plugin.StateIsNull | plugin.StateIsSet
		return nil, nil
	}
	return group, nil
}
