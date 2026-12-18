// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"sort"

	"github.com/DataDog/datadog-api-client-go/v2/api/datadogV2"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers/datadog/connection"
	"go.mondoo.com/mql/types"
)

// agentHealthRemediationSteps returns the step texts in their stated order,
// which the API does not promise to match the order of the list.
func agentHealthRemediationSteps(r *datadogV2.AgentHealthRemediation) []string {
	if r == nil {
		return []string{}
	}
	steps := append([]datadogV2.AgentHealthRemediationStep(nil), r.Steps...)
	sort.SliceStable(steps, func(i, j int) bool { return steps[i].Order < steps[j].Order })
	out := make([]string, 0, len(steps))
	for _, s := range steps {
		out = append(out, s.Text)
	}
	return out
}

func agentHealthIssueArgs(d datadogV2.AgentHealthIssueData) map[string]*llx.RawData {
	attrs := d.Attributes
	var summary *string
	if attrs.Remediation != nil {
		summary = attrs.Remediation.Summary
	}
	return map[string]*llx.RawData{
		"id":                 llx.StringData(d.Id),
		"issueName":          llx.StringData(attrs.IssueName),
		"issueType":          llx.StringData(attrs.IssueType),
		"title":              llx.StringDataPtr(attrs.Title),
		"description":        llx.StringDataPtr(attrs.Description),
		"category":           llx.StringDataPtr(attrs.Category),
		"severity":           llx.StringData(string(attrs.Severity)),
		"state":              llx.StringData(attrs.State),
		"resourceKind":       llx.StringData(string(attrs.ResourceKind)),
		"resourceId":         llx.StringData(attrs.ResourceId),
		"resourceType":       llx.StringDataPtr(attrs.ResourceType),
		"tags":               llx.ArrayData(toAnyStrings(attrs.Tags), types.String),
		"firstSeenAt":        llx.TimeDataPtr(attrs.FirstSeenAt),
		"updatedAt":          llx.TimeDataPtr(attrs.UpdatedAt),
		"remediationSummary": llx.StringDataPtr(summary),
		"remediationSteps":   llx.ArrayData(toAnyStrings(agentHealthRemediationSteps(attrs.Remediation)), types.String),
	}
}

func (r *mqlDatadog) agentHealthIssues() ([]any, error) {
	conn := r.MqlRuntime.Connection.(*connection.DatadogConnection)
	api := datadogV2.NewAgentHealthApi(conn.ApiClient())

	items, cancel := api.ListAgentHealthIssuesWithPagination(conn.AuthCtx())
	defer cancel()

	var all []any
	seen := map[string]struct{}{}
	for item := range items {
		if item.Error != nil {
			return nil, item.Error
		}
		d := item.Item
		if d.Id == "" {
			continue
		}
		if _, dup := seen[d.Id]; dup {
			continue
		}
		seen[d.Id] = struct{}{}
		res, err := CreateResource(r.MqlRuntime, "datadog.agentHealthIssue", agentHealthIssueArgs(d))
		if err != nil {
			return nil, err
		}
		all = append(all, res)
	}
	return all, nil
}

func (r *mqlDatadogAgentHealthIssue) id() (string, error) {
	return "datadog.agentHealthIssue/" + r.Id.Data, nil
}
