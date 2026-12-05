// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"context"
	"fmt"
	"strconv"

	"github.com/anthropics/anthropic-sdk-go/v2"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/types"
)

// claude.skill.version

func (r *mqlClaudeSkill) versions() ([]any, error) {
	client := conn(r.MqlRuntime).Client()
	versions, err := collectCursorPages(client.Beta.Skills.Versions.List(context.Background(), r.Id.Data,
		anthropic.BetaSkillVersionListParams{Limit: anthropic.Int(100)}))
	if err != nil {
		return nil, classifyAdminError(fmt.Errorf("listing versions of skill %s: %w", r.Id.Data, err), parentMissing)
	}

	res := make([]any, 0, len(versions))
	for _, v := range versions {
		mqlVersion, err := CreateResource(r.MqlRuntime, "claude.skill.version", skillVersionArgs(v))
		if err != nil {
			return nil, err
		}
		res = append(res, mqlVersion)
	}
	return res, nil
}

func skillVersionArgs(v anthropic.BetaSkillVersion) map[string]*llx.RawData {
	return map[string]*llx.RawData{
		"__id":        llx.StringData(v.SkillID + "/" + v.ID),
		"id":          llx.StringData(v.ID),
		"name":        llx.StringData(v.Name),
		"description": llx.StringData(v.Description),
		"createdAt":   llx.TimeDataPtr(nullableTime(v.CreatedAt)),
	}
}

// claude.agentVersion

func (r *mqlClaudeAgent) versions() ([]any, error) {
	client := conn(r.MqlRuntime).Client()
	versions, err := collectCursorPages(client.Beta.Agents.Versions.List(context.Background(), r.Id.Data,
		anthropic.BetaAgentVersionListParams{Limit: anthropic.Int(100)}))
	if err != nil {
		return nil, classifyAdminError(fmt.Errorf("listing versions of agent %s: %w", r.Id.Data, err), parentMissing)
	}

	res := make([]any, 0, len(versions))
	for _, a := range versions {
		mqlVersion, err := CreateResource(r.MqlRuntime, "claude.agentVersion", agentVersionArgs(a))
		if err != nil {
			return nil, err
		}
		res = append(res, mqlVersion)
	}
	return res, nil
}

// agentVersionArgs maps one version of an agent definition onto resource
// arguments. Every version carries the agent's id, so the id and the version
// number together key it.
func agentVersionArgs(a anthropic.BetaManagedAgentsAgent) map[string]*llx.RawData {
	mcpServers := make(map[string]any, len(a.MCPServers))
	for _, server := range a.MCPServers {
		mcpServers[server.Name] = server.URL
	}
	return map[string]*llx.RawData{
		"__id":                  llx.StringData(a.ID + "/" + strconv.FormatInt(a.Version, 10)),
		"version":               llx.IntData(a.Version),
		"name":                  llx.StringData(a.Name),
		"description":           llx.StringData(a.Description),
		"model":                 llx.StringData(string(a.Model.ID)),
		"system":                llx.StringData(a.System),
		"mcpServers":            llx.MapData(mcpServers, types.String),
		"executionIdentityType": llx.StringDataPtr(nullableString(a.ExecutionIdentity.Type)),
		"executionRoleArn":      executionRoleArn(a.ExecutionIdentity.Type, a.ExecutionIdentity.RoleARN),
		"createdAt":             llx.TimeDataPtr(nullableTime(a.CreatedAt)),
		"updatedAt":             llx.TimeDataPtr(nullableTime(a.UpdatedAt)),
		"archivedAt":            llx.TimeDataPtr(nullableTime(a.ArchivedAt)),
	}
}
