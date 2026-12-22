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
	// analyticsActorUsageGroupBy breaks usage out by who and what it is
	// attributed to. It is a report of its own: adding these dimensions to
	// analyticsUsageGroupBy would split the rows that report returns.
	analyticsActorUsageGroupBy = []anthropic.BetaAnalyticsUsageGroupBy{
		anthropic.BetaAnalyticsUsageGroupByActor,
		anthropic.BetaAnalyticsUsageGroupByAPIKeyID,
		anthropic.BetaAnalyticsUsageGroupByDeploymentID,
		anthropic.BetaAnalyticsUsageGroupByProduct,
		anthropic.BetaAnalyticsUsageGroupByClaudeTagCategory,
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

// claude.organization.analyticsActorUsageEntry

// analyticsActorWindowDays is how far back the per-identity report reads, long
// enough to see a deployment that runs once a month in most cases. The API
// takes at most 31 days, and the window also holds today so far.
const analyticsActorWindowDays = 30

type mqlClaudeOrganizationAnalyticsActorUsageEntryInternal struct {
	cacheAPIKeyID string
}

// analyticsActorID returns the tagged id of the identity a row is attributed
// to. A federated identity has none.
func analyticsActorID(a anthropic.BetaAnalyticsActorUnion) string {
	switch {
	case a.UserID != "":
		return a.UserID
	case a.ServiceAccountID != "":
		return a.ServiceAccountID
	}
	return a.APIKeyID
}

// analyticsActorUsageKey keys a row by its window start and every grouped
// dimension. Values are quoted, since a federated subject can hold the
// separator, and a federated identity is told apart by its provider as well.
func analyticsActorUsageKey(item anthropic.BetaAnalyticsUsageItem) string {
	g, a := item.Group, item.Group.Actor
	return fmt.Sprintf("actorUsage/%s/%q/%q/%q/%q/%q/%q/%q/%q/%q/%q/%q/%q", item.StartingAt.UTC().Format(time.RFC3339),
		a.Type, analyticsActorID(a), a.Provider.Type, a.Provider.AccountID, a.Provider.SubscriptionID,
		a.Provider.ProjectNumber, a.Provider.Issuer, a.Subject,
		g.APIKeyID, g.DeploymentID, g.Product, g.ClaudeTagCategory)
}

// analyticsActorUsageIDs returns one unique id per row. The API reports each
// identity it cannot render as a row of its own with a null actor, so rows can
// agree on every dimension; those are numbered in report order.
func analyticsActorUsageIDs(items []anthropic.BetaAnalyticsUsageItem) []string {
	ids := make([]string, 0, len(items))
	seen := map[string]int{}
	for _, item := range items {
		key := analyticsActorUsageKey(item)
		seen[key]++
		ids = append(ids, fmt.Sprintf("%s/%d", key, seen[key]))
	}
	return ids
}

func analyticsActorUsageArgs(id string, item anthropic.BetaAnalyticsUsageItem) map[string]*llx.RawData {
	g, a, u := item.Group, item.Group.Actor, item.Usage
	userDeleted := llx.NilData
	if a.JSON.Deleted.Valid() {
		userDeleted = llx.BoolData(a.Deleted)
	}
	return map[string]*llx.RawData{
		"__id":                       llx.StringData(id),
		"startingAt":                 llx.TimeDataPtr(nullableTime(item.StartingAt)),
		"endingAt":                   llx.TimeDataPtr(nullableTime(item.EndingAt)),
		"actorType":                  llx.StringDataPtr(nullableString(a.Type)),
		"actorId":                    llx.StringDataPtr(nullableString(analyticsActorID(a))),
		"userEmailAddress":           llx.StringDataPtr(nullableString(a.EmailAddress)),
		"userDeleted":                userDeleted,
		"federatedSubject":           llx.StringDataPtr(nullableString(a.Subject)),
		"federatedProviderType":      llx.StringDataPtr(nullableString(a.Provider.Type)),
		"deploymentId":               llx.StringDataPtr(nullableString(g.DeploymentID)),
		"product":                    llx.StringDataPtr(nullableString(g.Product)),
		"claudeTagCategory":          llx.StringDataPtr(nullableString(string(g.ClaudeTagCategory))),
		"uncachedInputTokens":        llx.IntData(u.UncachedInputTokens),
		"cacheReadInputTokens":       llx.IntData(u.CacheReadInputTokens),
		"cacheCreation5mInputTokens": llx.IntData(u.CacheCreation.Ephemeral5mInputTokens),
		"cacheCreation1hInputTokens": llx.IntData(u.CacheCreation.Ephemeral1hInputTokens),
		"outputTokens":               llx.IntData(u.OutputTokens),
		"totalTokens":                llx.IntData(u.TotalTokens),
		"requests":                   nullableRequests(u.JSON.Requests.Valid(), u.Requests),
	}
}

func (r *mqlClaudeOrganization) analyticsActorUsage() ([]any, error) {
	client, err := adminSDKClient(r.MqlRuntime)
	if err != nil {
		return nil, err
	}
	start, _ := analyticsDayWindow(time.Now(), analyticsActorWindowDays)
	items, err := collectReportPages(client.Beta.Organization.Analytics.Usage.List(context.Background(),
		anthropic.BetaOrganizationAnalyticsUsageListParams{
			StartingAt: start,
			GroupBy:    analyticsActorUsageGroupBy,
			Limit:      anthropic.Int(1000),
		}))
	if err != nil {
		return nil, classifyAnalyticsError(fmt.Errorf("listing usage analytics by actor: %w", err))
	}

	ids := analyticsActorUsageIDs(items)
	res := make([]any, 0, len(items))
	for i, item := range items {
		mqlEntry, err := CreateResource(r.MqlRuntime, "claude.organization.analyticsActorUsageEntry", analyticsActorUsageArgs(ids[i], item))
		if err != nil {
			return nil, err
		}
		mqlEntry.(*mqlClaudeOrganizationAnalyticsActorUsageEntry).cacheAPIKeyID = item.Group.APIKeyID
		res = append(res, mqlEntry)
	}
	return res, nil
}

// filterActorUsage returns the entries keep accepts.
func filterActorUsage(entries []any, keep func(*mqlClaudeOrganizationAnalyticsActorUsageEntry) bool) []any {
	res := []any{}
	for _, item := range entries {
		if entry, ok := item.(*mqlClaudeOrganizationAnalyticsActorUsageEntry); ok && keep(entry) {
			res = append(res, entry)
		}
	}
	return res
}

func (r *mqlClaudeDeployment) analyticsActorUsage() ([]any, error) {
	entries, err := organizationList(r.MqlRuntime, (*mqlClaudeOrganization).GetAnalyticsActorUsage)
	if err != nil {
		return nil, err
	}
	return filterActorUsage(entries, func(e *mqlClaudeOrganizationAnalyticsActorUsageEntry) bool {
		return e.DeploymentId.Data == r.Id.Data
	}), nil
}

func (r *mqlClaudeOrganizationServiceAccount) analyticsActorUsage() ([]any, error) {
	entries, err := organizationList(r.MqlRuntime, (*mqlClaudeOrganization).GetAnalyticsActorUsage)
	if err != nil {
		return nil, err
	}
	return filterActorUsage(entries, func(e *mqlClaudeOrganizationAnalyticsActorUsageEntry) bool {
		return e.ActorId.Data == r.Id.Data
	}), nil
}

func (r *mqlClaudeOrganizationAnalyticsActorUsageEntry) member() (*mqlClaudeOrganizationMember, error) {
	return actorMember(r.MqlRuntime, r.ActorId.Data, &r.Member)
}

func (r *mqlClaudeOrganizationAnalyticsActorUsageEntry) serviceAccount() (*mqlClaudeOrganizationServiceAccount, error) {
	return actorServiceAccount(r.MqlRuntime, r.ActorId.Data, &r.ServiceAccount)
}

func (r *mqlClaudeOrganizationAnalyticsActorUsageEntry) apiKey() (*mqlClaudeOrganizationApiKey, error) {
	return actorAPIKey(r.MqlRuntime, r.cacheAPIKeyID, &r.ApiKey)
}

func (r *mqlClaudeOrganizationAnalyticsActorUsageEntry) deployment() (*mqlClaudeDeployment, error) {
	d, ok, err := lookupClaudeChild[*mqlClaudeDeployment](r.MqlRuntime, r.DeploymentId.Data, (*mqlClaude).GetDeployments)
	if err != nil {
		return nil, err
	}
	if !ok {
		r.Deployment.State = plugin.StateIsNull | plugin.StateIsSet
		return nil, nil
	}
	return d, nil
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
	return analyticsDayWindow(now, 7)
}

// analyticsDayWindow is the window of the given number of complete UTC days
// before today, for the reports that take whole days with an exclusive end
// date.
func analyticsDayWindow(now time.Time, days int) (time.Time, time.Time) {
	d := now.UTC()
	end := time.Date(d.Year(), d.Month(), d.Day(), 0, 0, 0, 0, time.UTC)
	return end.AddDate(0, 0, -days), end
}

// analyticsUserWindowDays is the window the per-user report covers. The
// report withholds the tagged request count for a window over 31 days.
const analyticsUserWindowDays = 30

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

// claude.organization.analyticsUserEntry

type mqlClaudeOrganizationAnalyticsUserEntryInternal struct {
	cacheUserID string
}

func analyticsUserArgs(start, end time.Time, item anthropic.AnalyticsUserActivity) map[string]*llx.RawData {
	return map[string]*llx.RawData{
		"__id":                       llx.StringData("user/" + start.UTC().Format(time.DateOnly) + "/" + item.User.ID),
		"startingAt":                 llx.TimeData(start),
		"endingAt":                   llx.TimeData(end),
		"emailAddress":               llx.StringDataPtr(nullableString(item.User.EmailAddress)),
		"lastActivityAt":             llx.TimeDataPtr(nullableTime(item.LastActivityDate)),
		"webSearchCount":             nullableRequests(item.JSON.WebSearchCount.Valid(), item.WebSearchCount),
		"taggedRequestCount":         nullableRequests(item.JSON.ClaudeAppsTaggedRequestCount.Valid(), item.ClaudeAppsTaggedRequestCount),
		"connectorFileUploadCount":   nullableRequests(item.JSON.ConnectorFileUploadCount.Valid(), item.ConnectorFileUploadCount),
		"connectorFileDownloadCount": nullableRequests(item.JSON.ConnectorFileDownloadCount.Valid(), item.ConnectorFileDownloadCount),
	}
}

func (r *mqlClaudeOrganization) analyticsUsers() ([]any, error) {
	client, err := adminSDKClient(r.MqlRuntime)
	if err != nil {
		return nil, err
	}
	start, end := analyticsDayWindow(time.Now(), analyticsUserWindowDays)
	items, err := collectCursorPages(client.Organization.Analytics.Users.List(context.Background(),
		anthropic.OrganizationAnalyticsUserListParams{
			StartingDate: anthropic.Time(start),
			EndingDate:   anthropic.Time(end),
			Limit:        anthropic.Int(1000),
		}))
	if err != nil {
		return nil, classifyAnalyticsError(fmt.Errorf("listing user analytics: %w", err))
	}

	res := make([]any, 0, len(items))
	for _, item := range items {
		mqlEntry, err := CreateResource(r.MqlRuntime, "claude.organization.analyticsUserEntry", analyticsUserArgs(start, end, item))
		if err != nil {
			return nil, err
		}
		mqlEntry.(*mqlClaudeOrganizationAnalyticsUserEntry).cacheUserID = item.User.ID
		res = append(res, mqlEntry)
	}
	return res, nil
}

func (r *mqlClaudeOrganizationAnalyticsUserEntry) member() (*mqlClaudeOrganizationMember, error) {
	member, ok, err := lookupMember(r.MqlRuntime, r.cacheUserID)
	if err != nil {
		return nil, err
	}
	if !ok {
		r.Member.State = plugin.StateIsNull | plugin.StateIsSet
		return nil, nil
	}
	return member, nil
}

// lookupPlugin resolves a Plugins API id against the organization's cached
// plugin list.
func lookupPlugin(runtime *plugin.Runtime, id string) (*mqlClaudeOrganizationPlugin, bool, error) {
	return lookupOrganizationChild[*mqlClaudeOrganizationPlugin](runtime, id, (*mqlClaudeOrganization).GetPlugins)
}

// claude.organization.analyticsPluginEntry

type mqlClaudeOrganizationAnalyticsPluginEntryInternal struct {
	cachePluginID string
}

// analyticsPluginArgs maps a plugin activity row onto resource arguments.
// The row's plugin_id carries the qualified name today and a Plugins API id
// in a later API version, so the plugin is keyed by organization_plugin_id
// and the row by every name it carries.
func analyticsPluginArgs(start, end time.Time, item anthropic.AnalyticsPluginActivity) map[string]*llx.RawData {
	return map[string]*llx.RawData{
		"__id": llx.StringData("plugin/" + start.UTC().Format(time.DateOnly) + "/" + item.Product + "/" +
			item.OrganizationPluginID + "/" + item.QualifiedPluginName + "/" + item.PluginName),
		"startingAt":      llx.TimeData(start),
		"endingAt":        llx.TimeData(end),
		"name":            llx.StringDataPtr(nullableString(item.PluginName)),
		"qualifiedName":   llx.StringDataPtr(nullableString(item.QualifiedPluginName)),
		"product":         llx.StringDataPtr(nullableString(item.Product)),
		"installCount":    nullableRequests(item.JSON.InstallCount.Valid(), item.InstallCount),
		"invocationCount": nullableRequests(item.JSON.InvocationCount.Valid(), item.InvocationCount),
		"userCount":       nullableRequests(item.JSON.DistinctUserCount.Valid(), item.DistinctUserCount),
	}
}

func (r *mqlClaudeOrganization) analyticsPlugins() ([]any, error) {
	client, err := adminSDKClient(r.MqlRuntime)
	if err != nil {
		return nil, err
	}
	start, end := analyticsDayWindow(time.Now(), 7)
	items, err := collectCursorPages(client.Organization.Analytics.Plugins.List(context.Background(),
		anthropic.OrganizationAnalyticsPluginListParams{
			StartingDate: anthropic.Time(start),
			EndingDate:   anthropic.Time(end),
			GroupBy:      []anthropic.AnalyticsPluginGroupBy{anthropic.AnalyticsPluginGroupByProduct},
			Limit:        anthropic.Int(1000),
		}))
	if err != nil {
		return nil, classifyAnalyticsError(fmt.Errorf("listing plugin analytics: %w", err))
	}

	res := make([]any, 0, len(items))
	for _, item := range items {
		mqlEntry, err := CreateResource(r.MqlRuntime, "claude.organization.analyticsPluginEntry", analyticsPluginArgs(start, end, item))
		if err != nil {
			return nil, err
		}
		mqlEntry.(*mqlClaudeOrganizationAnalyticsPluginEntry).cachePluginID = item.OrganizationPluginID
		res = append(res, mqlEntry)
	}
	return res, nil
}

func (r *mqlClaudeOrganizationAnalyticsPluginEntry) plugin() (*mqlClaudeOrganizationPlugin, error) {
	p, ok, err := lookupPlugin(r.MqlRuntime, r.cachePluginID)
	if err != nil {
		return nil, err
	}
	if !ok {
		r.Plugin.State = plugin.StateIsNull | plugin.StateIsSet
		return nil, nil
	}
	return p, nil
}

// claude.organization.analyticsConnectorEntry

func analyticsConnectorArgs(start, end time.Time, item anthropic.AnalyticsConnectorActivity) map[string]*llx.RawData {
	return map[string]*llx.RawData{
		"__id":                    llx.StringData("connector/" + start.UTC().Format(time.DateOnly) + "/" + item.Product + "/" + item.ConnectorName),
		"startingAt":              llx.TimeData(start),
		"endingAt":                llx.TimeData(end),
		"name":                    llx.StringDataPtr(nullableString(item.ConnectorName)),
		"displayName":             llx.StringDataPtr(nullableString(item.ConnectorDisplayName)),
		"product":                 llx.StringDataPtr(nullableString(item.Product)),
		"readCallCount":           nullableRequests(item.JSON.ReadCallCount.Valid(), item.ReadCallCount),
		"writeCallCount":          nullableRequests(item.JSON.WriteCallCount.Valid(), item.WriteCallCount),
		"unclassifiedCallCount":   nullableRequests(item.JSON.UnclassifiedCallCount.Valid(), item.UnclassifiedCallCount),
		"userCount":               nullableRequests(item.JSON.DistinctUserCount.Valid(), item.DistinctUserCount),
		"individualAuthUserCount": nullableRequests(item.JSON.IndividualAuthDistinctUserCount.Valid(), item.IndividualAuthDistinctUserCount),
		"managedAuthUserCount":    nullableRequests(item.JSON.ManagedAuthDistinctUserCount.Valid(), item.ManagedAuthDistinctUserCount),
	}
}

func (r *mqlClaudeOrganization) analyticsConnectors() ([]any, error) {
	client, err := adminSDKClient(r.MqlRuntime)
	if err != nil {
		return nil, err
	}
	start, end := analyticsDayWindow(time.Now(), 7)
	items, err := collectCursorPages(client.Organization.Analytics.Connectors.List(context.Background(),
		anthropic.OrganizationAnalyticsConnectorListParams{
			StartingDate: anthropic.Time(start),
			EndingDate:   anthropic.Time(end),
			GroupBy:      []anthropic.AnalyticsConnectorGroupBy{anthropic.AnalyticsConnectorGroupByProduct},
			Limit:        anthropic.Int(1000),
		}))
	if err != nil {
		return nil, classifyAnalyticsError(fmt.Errorf("listing connector analytics: %w", err))
	}

	res := make([]any, 0, len(items))
	for _, item := range items {
		mqlEntry, err := CreateResource(r.MqlRuntime, "claude.organization.analyticsConnectorEntry", analyticsConnectorArgs(start, end, item))
		if err != nil {
			return nil, err
		}
		res = append(res, mqlEntry)
	}
	return res, nil
}

// claude.organization.analyticsSkillEntry

type mqlClaudeOrganizationAnalyticsSkillEntryInternal struct {
	cachePluginID string
}

func analyticsSkillArgs(start, end time.Time, item anthropic.AnalyticsSkillActivity) map[string]*llx.RawData {
	return map[string]*llx.RawData{
		"__id":                  llx.StringData("skill/" + start.UTC().Format(time.DateOnly) + "/" + item.PluginID + "/" + item.SkillName),
		"startingAt":            llx.TimeData(start),
		"endingAt":              llx.TimeData(end),
		"name":                  llx.StringDataPtr(nullableString(item.SkillName)),
		"displayName":           llx.StringDataPtr(nullableString(item.SkillDisplayName)),
		"shareStatus":           llx.StringDataPtr(nullableString(string(item.ShareStatus))),
		"invocationCount":       nullableRequests(item.JSON.InvocationCount.Valid(), item.InvocationCount),
		"userCount":             nullableRequests(item.JSON.DistinctUserCount.Valid(), item.DistinctUserCount),
		"estimatedOverageSpend": llx.StringDataPtr(nullableString(item.EstimatedOverageSpend)),
		"listAmount":            llx.StringDataPtr(nullableString(item.AttributedListPrice)),
		"currency":              llx.StringDataPtr(nullableString(item.Currency)),
	}
}

func (r *mqlClaudeOrganization) analyticsSkills() ([]any, error) {
	client, err := adminSDKClient(r.MqlRuntime)
	if err != nil {
		return nil, err
	}
	start, end := analyticsDayWindow(time.Now(), 7)
	items, err := collectCursorPages(client.Organization.Analytics.Skills.List(context.Background(),
		anthropic.OrganizationAnalyticsSkillListParams{
			StartingDate: anthropic.Time(start),
			EndingDate:   anthropic.Time(end),
			Limit:        anthropic.Int(1000),
		}))
	if err != nil {
		return nil, classifyAnalyticsError(fmt.Errorf("listing skill analytics: %w", err))
	}

	res := make([]any, 0, len(items))
	for _, item := range items {
		mqlEntry, err := CreateResource(r.MqlRuntime, "claude.organization.analyticsSkillEntry", analyticsSkillArgs(start, end, item))
		if err != nil {
			return nil, err
		}
		mqlEntry.(*mqlClaudeOrganizationAnalyticsSkillEntry).cachePluginID = item.PluginID
		res = append(res, mqlEntry)
	}
	return res, nil
}

func (r *mqlClaudeOrganizationAnalyticsSkillEntry) plugin() (*mqlClaudeOrganizationPlugin, error) {
	p, ok, err := lookupPlugin(r.MqlRuntime, r.cachePluginID)
	if err != nil {
		return nil, err
	}
	if !ok {
		r.Plugin.State = plugin.StateIsNull | plugin.StateIsSet
		return nil, nil
	}
	return p, nil
}
