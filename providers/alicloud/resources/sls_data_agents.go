// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	slsclient "github.com/alibabacloud-go/sls-20201230/v6/client"
	tea "github.com/alibabacloud-go/tea/tea"
	"github.com/rs/zerolog/log"

	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/alicloud/connection"
	"go.mondoo.com/mql/types"
)

// slsDataAgentPageSize is the page size for ListDataAgents, its documented
// maximum.
const slsDataAgentPageSize int64 = 100

// slsMaxDataAgentPages bounds the cursor walk, so a server that keeps
// returning a cursor cannot loop forever.
const slsMaxDataAgentPages = 1000

// mqlAlicloudLogDataAgentInternal keeps the role ARN the ramRole accessor
// resolves.
type mqlAlicloudLogDataAgentInternal struct {
	cacheRoleArn string
}

// dataAgents lists the Log Service data agents of every enabled region.
// ListDataAgents is an account-level call per region, not per project. A
// first-page error skips the region; a later one fails the list, because a
// truncated walk would report fewer agents than exist.
func (r *mqlAlicloudLog) dataAgents() ([]any, error) {
	conn := r.MqlRuntime.Connection.(*connection.AlicloudConnection)
	regions, err := conn.GetRegions()
	if err != nil {
		return nil, err
	}

	res := []any{}
	for _, region := range regions {
		client, err := conn.SlsClient(region)
		if err != nil {
			return nil, err
		}
		items, pages, err := slsListDataAgents(func(token *string) (*slsclient.ListDataAgentsResponseBody, error) {
			resp, err := client.ListDataAgents(&slsclient.ListDataAgentsRequest{
				MaxResults: tea.Int64(slsDataAgentPageSize),
				NextToken:  token,
			})
			if err != nil {
				return nil, err
			}
			if resp == nil {
				return nil, nil
			}
			return resp.Body, nil
		})
		if err != nil {
			if pages == 0 {
				logSkippedRegion(err, "Log Service data agent", region)
				continue
			}
			return nil, classifyAlicloudError(err, "log:ListDataAgents")
		}
		for _, item := range items {
			resource, err := CreateResource(r.MqlRuntime, "alicloud.log.dataAgent", slsDataAgentArgs(region, item))
			if err != nil {
				return nil, err
			}
			agent := resource.(*mqlAlicloudLogDataAgent)
			agent.cacheRoleArn = tea.StringValue(item.RoleArn)
			res = append(res, agent)
		}
	}
	return res, nil
}

// slsListDataAgents follows the nextToken cursor through fetch and returns
// the named agents with the number of pages read, so the caller can tell a
// first-page failure from a later one. The walk also ends when the cursor
// repeats or the page limit is reached.
func slsListDataAgents(fetch func(token *string) (*slsclient.ListDataAgentsResponseBody, error)) ([]*slsclient.ListDataAgentsResponseBodyItems, int, error) {
	res := []*slsclient.ListDataAgentsResponseBodyItems{}
	var token *string
	seenTokens := map[string]bool{}
	pages := 0
	for range slsMaxDataAgentPages {
		body, err := fetch(token)
		if err != nil {
			return res, pages, err
		}
		pages++
		if body == nil {
			break
		}
		for _, item := range body.Items {
			if item == nil || tea.StringValue(item.Name) == "" {
				log.Debug().Msg("alicloud> skipping Log Service data agent with no name")
				continue
			}
			res = append(res, item)
		}
		next := tea.StringValue(body.NextToken)
		if next == "" || seenTokens[next] {
			break
		}
		seenTokens[next] = true
		token = tea.String(next)
	}
	return res, pages, nil
}

// slsDataAgentArgs maps a ListDataAgents entry onto the resource fields. The
// system prompt is not mapped.
func slsDataAgentArgs(region string, item *slsclient.ListDataAgentsResponseBodyItems) map[string]*llx.RawData {
	name := tea.StringValue(item.Name)
	return map[string]*llx.RawData{
		"__id":          llx.StringData("alicloud.log.dataAgent/" + region + "/" + name),
		"regionId":      llx.StringData(region),
		"name":          llx.StringData(name),
		"displayName":   llx.StringDataPtr(item.DisplayName),
		"description":   llx.StringDataPtr(item.Description),
		"contextModels": llx.ArrayData(sasStrings(item.ContextModels), types.String),
		"createdAt":     llx.TimeDataPtr(parseAlicloudTime(item.CreatedAt)),
		"updatedAt":     llx.TimeDataPtr(parseAlicloudTime(item.UpdatedAt)),
	}
}

func (r *mqlAlicloudLogDataAgent) id() (string, error) {
	return "alicloud.log.dataAgent/" + r.RegionId.Data + "/" + r.Name.Data, nil
}

func (r *mqlAlicloudLogDataAgent) ramRole() (*mqlAlicloudRamRole, error) {
	roleName := ramRoleNameFromArn(r.cacheRoleArn)
	if roleName == "" {
		r.RamRole.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	role, err := resolveRamRole(r.MqlRuntime, roleName)
	if err != nil {
		// the role may have been deleted, or belong to another account
		log.Debug().Err(err).Str("role", roleName).
			Msg("alicloud> could not resolve the RAM role of a Log Service data agent")
		r.RamRole.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	return role, nil
}
