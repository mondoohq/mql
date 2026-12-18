// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"context"

	"github.com/newrelic/newrelic-client-go/v2/pkg/workflows"
	"github.com/rs/zerolog/log"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/newrelic/connection"
	"go.mondoo.com/mql/types"
)

// -----------------------------------------------------------------------------
// wire types
// -----------------------------------------------------------------------------

// apiWorkflowEnrichment keeps a local shape because the SDK types the
// configurations as an interface slice, which encoding/json cannot decode into.
// Only the NRQL configuration exists today, and its query is the one value
// read.
type apiWorkflowEnrichment struct {
	ID             string `json:"id"`
	Name           string `json:"name"`
	Type           string `json:"type"`
	Configurations []struct {
		Query string `json:"query"`
	} `json:"configurations"`
}

// apiWorkflow reuses the SDK's filter and destination configuration types,
// whose fields are plain scalars, and decodes the three timestamps with nrTime
// so an absent lastRun stays null instead of an unparsed string.
type apiWorkflow struct {
	ID                        string                                          `json:"id"`
	GUID                      string                                          `json:"guid"`
	Name                      string                                          `json:"name"`
	AccountID                 int                                             `json:"accountId"`
	WorkflowEnabled           bool                                            `json:"workflowEnabled"`
	DestinationsEnabled       bool                                            `json:"destinationsEnabled"`
	EnrichmentsEnabled        bool                                            `json:"enrichmentsEnabled"`
	MutingRulesHandling       string                                          `json:"mutingRulesHandling"`
	IssuesFilter              *workflows.AiWorkflowsFilter                    `json:"issuesFilter"`
	DestinationConfigurations []workflows.AiWorkflowsDestinationConfiguration `json:"destinationConfigurations"`
	Enrichments               []apiWorkflowEnrichment                         `json:"enrichments"`
	CreatedAt                 nrTime                                          `json:"createdAt"`
	UpdatedAt                 nrTime                                          `json:"updatedAt"`
	LastRun                   nrTime                                          `json:"lastRun"`
}

type apiWorkflowsPage struct {
	NextCursor string        `json:"nextCursor"`
	TotalCount int           `json:"totalCount"`
	Entities   []apiWorkflow `json:"entities"`
}

const workflowsQuery = `query($accountId: Int!, $cursor: String) {
  actor { account(id: $accountId) { aiWorkflows {
    workflows(cursor: $cursor) {
      nextCursor
      totalCount
      entities {
        id
        guid
        name
        accountId
        workflowEnabled
        destinationsEnabled
        enrichmentsEnabled
        mutingRulesHandling
        issuesFilter {
          id
          name
          type
          accountId
          predicates { attribute operator values }
        }
        destinationConfigurations {
          channelId
          name
          type
          notificationTriggers
          updateOriginalMessage
        }
        enrichments {
          id
          name
          type
          configurations { ... on AiWorkflowsNrqlConfiguration { query } }
        }
        createdAt
        updatedAt
        lastRun
      }
    }
  } } }
}`

func fetchWorkflows(ctx context.Context, client *connection.Client, accountID int) ([]apiWorkflow, error) {
	var out []apiWorkflow

	err := walkPages("workflows", func(cursor string) (string, error) {
		var resp struct {
			Actor struct {
				Account struct {
					AiWorkflows struct {
						Workflows apiWorkflowsPage `json:"workflows"`
					} `json:"aiWorkflows"`
				} `json:"account"`
			} `json:"actor"`
		}
		vars := cursorVars(cursor, map[string]any{"accountId": accountID})
		if err := client.Query(ctx, workflowsQuery, vars, &resp); err != nil {
			return "", err
		}
		page := resp.Actor.Account.AiWorkflows.Workflows
		out = append(out, page.Entities...)
		return page.NextCursor, nil
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

func cachedWorkflows(runtime *plugin.Runtime) ([]apiWorkflow, error) {
	return memoized(runtime, "workflows", func(ctx context.Context, conn *connection.NewrelicConnection) ([]apiWorkflow, error) {
		return fetchWorkflows(ctx, conn.Client(), conn.AccountID())
	})
}

// -----------------------------------------------------------------------------
// dict builders
// -----------------------------------------------------------------------------

// workflowIssuesFilterDict renders the issues filter. A workflow without a
// filter yields an empty predicate list rather than null, because New Relic
// treats both the same way: every issue matches.
func workflowIssuesFilterDict(filter *workflows.AiWorkflowsFilter) map[string]any {
	predicates := []any{}
	res := map[string]any{"name": "", "type": "", "predicates": predicates}
	if filter == nil {
		return res
	}
	for _, p := range filter.Predicates {
		values := make([]any, 0, len(p.Values))
		for _, v := range p.Values {
			values = append(values, v)
		}
		predicates = append(predicates, map[string]any{
			"attribute": p.Attribute,
			"operator":  string(p.Operator),
			"values":    values,
		})
	}
	res["name"] = filter.Name
	res["type"] = string(filter.Type)
	res["predicates"] = predicates
	return res
}

func workflowDestinationsDict(configs []workflows.AiWorkflowsDestinationConfiguration) []any {
	res := make([]any, 0, len(configs))
	for _, c := range configs {
		triggers := make([]any, 0, len(c.NotificationTriggers))
		for _, t := range c.NotificationTriggers {
			triggers = append(triggers, string(t))
		}
		entry := map[string]any{
			"channelId":             c.ChannelId,
			"name":                  c.Name,
			"type":                  string(c.Type),
			"notificationTriggers":  triggers,
			"updateOriginalMessage": nil,
		}
		if c.UpdateOriginalMessage != nil {
			entry["updateOriginalMessage"] = *c.UpdateOriginalMessage
		}
		res = append(res, entry)
	}
	return res
}

func workflowEnrichmentsDict(enrichments []apiWorkflowEnrichment) []any {
	res := make([]any, 0, len(enrichments))
	for _, e := range enrichments {
		queries := make([]any, 0, len(e.Configurations))
		for _, c := range e.Configurations {
			if c.Query != "" {
				queries = append(queries, c.Query)
			}
		}
		res = append(res, map[string]any{
			"name":    e.Name,
			"type":    e.Type,
			"queries": queries,
		})
	}
	return res
}

// -----------------------------------------------------------------------------
// resource
// -----------------------------------------------------------------------------

// mqlNewrelicWorkflowInternal keeps the channel IDs and account the workflow's
// references resolve against.
type mqlNewrelicWorkflowInternal struct {
	cachedChannelIDs []string
	cachedAccountID  int
}

func newWorkflowResource(runtime *plugin.Runtime, wf apiWorkflow) (*mqlNewrelicWorkflow, error) {
	scope, err := accountScope(runtime, wf.AccountID)
	if err != nil {
		return nil, err
	}

	res, err := CreateResource(runtime, "newrelic.workflow", map[string]*llx.RawData{
		"__id":                llx.StringData("workflow/" + scope + "/" + wf.ID),
		"id":                  llx.StringData(wf.ID),
		"guid":                llx.StringData(wf.GUID),
		"name":                llx.StringData(wf.Name),
		"enabled":             llx.BoolData(wf.WorkflowEnabled),
		"destinationsEnabled": llx.BoolData(wf.DestinationsEnabled),
		"enrichmentsEnabled":  llx.BoolData(wf.EnrichmentsEnabled),
		"mutingRulesHandling": llx.StringData(wf.MutingRulesHandling),
		"issuesFilter":        llx.DictData(workflowIssuesFilterDict(wf.IssuesFilter)),
		"destinations":        llx.ArrayData(workflowDestinationsDict(wf.DestinationConfigurations), types.Dict),
		"enrichments":         llx.ArrayData(workflowEnrichmentsDict(wf.Enrichments), types.Dict),
		"createdAt":           llx.TimeDataPtr(wf.CreatedAt.Time()),
		"updatedAt":           llx.TimeDataPtr(wf.UpdatedAt.Time()),
		"lastRunAt":           llx.TimeDataPtr(wf.LastRun.Time()),
	})
	if err != nil {
		return nil, err
	}

	mqlWorkflow := res.(*mqlNewrelicWorkflow)
	for _, c := range wf.DestinationConfigurations {
		if c.ChannelId != "" {
			mqlWorkflow.cachedChannelIDs = append(mqlWorkflow.cachedChannelIDs, c.ChannelId)
		}
	}
	mqlWorkflow.cachedAccountID = wf.AccountID
	return mqlWorkflow, nil
}

func (r *mqlNewrelic) workflows() ([]any, error) {
	list, err := cachedWorkflows(r.MqlRuntime)
	if err != nil {
		return nil, err
	}
	res := make([]any, 0, len(list))
	for _, wf := range list {
		mqlWorkflow, err := newWorkflowResource(r.MqlRuntime, wf)
		if err != nil {
			return nil, err
		}
		res = append(res, mqlWorkflow)
	}
	return res, nil
}

// initNewrelicWorkflow resolves a workflow selected by id against the account's
// workflow list.
func initNewrelicWorkflow(runtime *plugin.Runtime, args map[string]*llx.RawData) (map[string]*llx.RawData, plugin.Resource, error) {
	return initFromCache(runtime, args, "newrelic.workflow", []string{"id"}, cachedWorkflows,
		func(wf apiWorkflow, _ string) string { return wf.ID },
		func(wf apiWorkflow) (plugin.Resource, error) { return newWorkflowResource(runtime, wf) })
}

// channels resolves against the account channel list that is read once per
// connection, so a workflow costs no extra request. A channel ID the list does
// not hold is left out and logged, since a workflow pointing at a channel the
// key cannot read (or one that was deleted) delivers nothing through it.
func (r *mqlNewrelicWorkflow) channels() ([]any, error) {
	if len(r.cachedChannelIDs) == 0 {
		return []any{}, nil
	}
	byID, err := notificationChannelsByID(r.MqlRuntime)
	if err != nil {
		return nil, err
	}

	res := make([]any, 0, len(r.cachedChannelIDs))
	for _, id := range r.cachedChannelIDs {
		channel, ok := byID[id]
		if !ok {
			log.Warn().Str("workflow", r.Id.Data).Str("channel", id).
				Msg("newrelic> workflow references a notification channel that is not in the account channel list")
			continue
		}
		mqlChannel, err := newNotificationChannelResource(r.MqlRuntime, *channel)
		if err != nil {
			return nil, err
		}
		res = append(res, mqlChannel)
	}
	return res, nil
}

func (r *mqlNewrelicWorkflow) account() (*mqlNewrelicAccount, error) {
	account, found, err := resolveAccountOrConnected(r.MqlRuntime, r.cachedAccountID)
	if err != nil {
		return nil, err
	}
	if !found {
		r.Account.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	return account, nil
}

// resolveAccountOrConnected resolves an account a record names, falling back
// to the connected account for records listed under it that leave the account
// ID out.
func resolveAccountOrConnected(runtime *plugin.Runtime, accountID int) (*mqlNewrelicAccount, bool, error) {
	if accountID <= 0 {
		conn, err := newrelicConn(runtime)
		if err != nil {
			return nil, false, err
		}
		accountID = conn.AccountID()
	}
	return resolveAccount(runtime, accountID)
}
