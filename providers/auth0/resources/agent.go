// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"context"
	"fmt"

	"github.com/auth0/go-auth0/v3/management"
	"github.com/rs/zerolog/log"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/auth0/connection"
)

// agents lists the AI agents registered in the tenant.
func (a *mqlAuth0) agents() ([]any, error) {
	ctx := context.Background()
	page, err := a.conn().Client().Agents.List(ctx, &management.ListAgentsRequestParameters{})
	list, err := collectPages(ctx, page, err)
	if err != nil {
		cerr := classifyAuth0Error(err, "read:agents")
		if !plugin.StructuredErrors() && isRefusal(cerr) {
			log.Debug().Err(err).Msg("auth0> agents are not readable; reporting null")
			return nil, nil
		}
		return nil, cerr
	}

	all := make([]any, 0, len(list))
	for _, ag := range list {
		if ag == nil || ag.AgentID == "" {
			continue
		}
		r, err := CreateResource(a.MqlRuntime, "auth0.agent", agentArgs(ag))
		if err != nil {
			return nil, err
		}
		all = append(all, r)
	}
	return all, nil
}

// agentArgs maps an SDK agent to the MQL field values.
func agentArgs(ag *management.AgentResponseContent) map[string]*llx.RawData {
	var metadata any
	if ag.Metadata != nil {
		metadata = map[string]any(ag.Metadata)
	}
	return map[string]*llx.RawData{
		"id":              llx.StringData(ag.AgentID),
		"name":            llx.StringData(ag.Name),
		"externalAgentId": llx.StringDataPtr(ag.ExternalAgentID),
		"metadata":        llx.DictData(metadata),
		"createdAt":       llx.TimeDataPtr(nonZeroTime(ag.CreatedAt)),
		"updatedAt":       llx.TimeDataPtr(nonZeroTime(ag.UpdatedAt)),
	}
}

// initAuth0Agent resolves an agent by its ID on demand, for typed references
// (auth0.client.agent) and direct lookups.
func initAuth0Agent(runtime *plugin.Runtime, args map[string]*llx.RawData) (map[string]*llx.RawData, plugin.Resource, error) {
	if len(args) > 2 {
		return args, nil, nil
	}

	idArg, ok := args["id"]
	if !ok {
		return nil, nil, fmt.Errorf("auth0.agent requires an id argument")
	}
	id, ok := idArg.Value.(string)
	if !ok || id == "" {
		return nil, nil, fmt.Errorf("auth0.agent requires a valid id")
	}

	conn := runtime.Connection.(*connection.Auth0Connection)
	ag, err := conn.Client().Agents.Read(context.Background(), id)
	if err != nil {
		return nil, nil, fmt.Errorf("auth0.agent with id %q not found: %w", id, classifyAuth0Error(err, "read:agents"))
	}

	res, err := CreateResource(runtime, "auth0.agent", agentArgs(ag))
	if err != nil {
		return nil, nil, err
	}
	return args, res, nil
}

// clients resolves the applications linked to this agent from the tenant's
// application list.
func (a *mqlAuth0Agent) clients() ([]any, error) {
	obj, err := CreateResource(a.MqlRuntime, "auth0", nil)
	if err != nil {
		return nil, err
	}
	all := obj.(*mqlAuth0).GetClients()
	if all.Error != nil {
		return nil, all.Error
	}

	res := []any{}
	for _, c := range all.Data {
		client, ok := c.(*mqlAuth0Client)
		if !ok || client.cacheAgentId == nil || *client.cacheAgentId != a.Id.Data {
			continue
		}
		res = append(res, client)
	}
	return res, nil
}

func (a *mqlAuth0Agent) id() (string, error) {
	return "auth0.agent/" + a.Id.Data, nil
}
