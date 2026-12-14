// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"context"

	cloudflare "github.com/cloudflare/cloudflare-go/v7"
	"github.com/cloudflare/cloudflare-go/v7/zero_trust"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers/cloudflare/connection"
)

type mqlCloudflareOneMcpPortalInternal struct {
	cacheServers []zero_trust.AccessAIControlMcpPortalListResponseServer
}

type mqlCloudflareOneMcpPortalServerInternal struct {
	cacheServer zero_trust.AccessAIControlMcpPortalListResponseServer
}

// mcpPortalCapability is a tool or prompt with its availability settings,
// shared by the SDK's separate tool and prompt types.
type mcpPortalCapability struct {
	Name          string
	Enabled       bool
	PortalEnabled *bool
	ServerEnabled *bool
}

func optionalBool(v bool, absent bool) *bool {
	if absent {
		return nil
	}
	return &v
}

func mcpPortalTools(s zero_trust.AccessAIControlMcpPortalListResponseServer) []mcpPortalCapability {
	out := make([]mcpPortalCapability, 0, len(s.UpdatedTools))
	for _, t := range s.UpdatedTools {
		out = append(out, mcpPortalCapability{
			Name:          t.Name,
			Enabled:       t.Enabled,
			PortalEnabled: optionalBool(t.PortalEnabled, t.JSON.PortalEnabled.IsNull()),
			ServerEnabled: optionalBool(t.ServerEnabled, t.JSON.ServerEnabled.IsNull()),
		})
	}
	return out
}

func mcpPortalPrompts(s zero_trust.AccessAIControlMcpPortalListResponseServer) []mcpPortalCapability {
	out := make([]mcpPortalCapability, 0, len(s.UpdatedPrompts))
	for _, p := range s.UpdatedPrompts {
		out = append(out, mcpPortalCapability{
			Name:          p.Name,
			Enabled:       p.Enabled,
			PortalEnabled: optionalBool(p.PortalEnabled, p.JSON.PortalEnabled.IsNull()),
			ServerEnabled: optionalBool(p.ServerEnabled, p.JSON.ServerEnabled.IsNull()),
		})
	}
	return out
}

// stringOrNil returns null for a string field the API omitted or sent as null.
func stringOrNil(v string, absent bool) *llx.RawData {
	if absent {
		return llx.NilData
	}
	return llx.StringData(v)
}

func (c *mqlCloudflareOne) mcpPortals() ([]any, error) {
	if c.AccountID == "" {
		return nil, errNoAccountBound
	}
	conn := c.MqlRuntime.Connection.(*connection.CloudflareConnection)

	result := []any{}
	seen := map[string]struct{}{}
	iter := conn.Cf.ZeroTrust.Access.AIControls.Mcp.Portals.ListAutoPaging(context.TODO(), zero_trust.AccessAIControlMcpPortalListParams{
		AccountID: cloudflare.F(c.AccountID),
	})
	for iter.Next() {
		rec := iter.Current()
		// The pager asks for page+1 until a page comes back empty, so a page
		// that repeats ends the walk instead of looping forever.
		if _, dup := seen[rec.ID]; dup {
			break
		}
		seen[rec.ID] = struct{}{}

		res, err := CreateResource(c.MqlRuntime, ResourceCloudflareOneMcpPortal, map[string]*llx.RawData{
			"__id":             llx.StringData("cloudflare.one.mcpPortal@" + c.AccountID + "/" + rec.ID),
			"id":               llx.StringData(rec.ID),
			"name":             llx.StringData(rec.Name),
			"hostname":         llx.StringData(rec.Hostname),
			"description":      llx.StringData(rec.Description),
			"codeMode":         stringOrNil(string(rec.CodeMode), rec.JSON.CodeMode.IsNull()),
			"secureWebGateway": boolOrNil(rec.SecureWebGateway, rec.JSON.SecureWebGateway.IsNull()),
			"createdBy":        llx.StringData(rec.CreatedBy),
			"createdAt":        timeOrNil(rec.CreatedAt),
			"modifiedBy":       llx.StringData(rec.ModifiedBy),
			"modifiedAt":       timeOrNil(rec.ModifiedAt),
		})
		if err != nil {
			return nil, err
		}
		portal := res.(*mqlCloudflareOneMcpPortal)
		portal.cacheServers = rec.Servers
		result = append(result, portal)
	}
	if err := iter.Err(); err != nil {
		return degradedList(err)
	}
	return result, nil
}

func (c *mqlCloudflareOneMcpPortal) servers() ([]any, error) {
	result := make([]any, 0, len(c.cacheServers))
	for _, s := range c.cacheServers {
		res, err := CreateResource(c.MqlRuntime, ResourceCloudflareOneMcpPortalServer, map[string]*llx.RawData{
			"__id":               llx.StringData(c.__id + "/server/" + s.ID),
			"id":                 llx.StringData(s.ID),
			"name":               llx.StringData(s.Name),
			"hostname":           llx.StringData(s.Hostname),
			"description":        stringOrNil(s.Description, s.JSON.Description.IsNull() || s.Description == ""),
			"authType":           llx.StringData(string(s.AuthType)),
			"onBehalf":           boolOrNil(s.OnBehalf, s.JSON.OnBehalf.IsNull()),
			"defaultDisabled":    boolOrNil(s.DefaultDisabled, s.JSON.DefaultDisabled.IsNull()),
			"secureWebGateway":   boolOrNil(s.SecureWebGateway, s.JSON.SecureWebGateway.IsNull()),
			"status":             stringOrNil(string(s.Status), s.JSON.Status.IsNull()),
			"lastSuccessfulSync": timeOrNil(s.LastSuccessfulSync),
		})
		if err != nil {
			return nil, err
		}
		server := res.(*mqlCloudflareOneMcpPortalServer)
		server.cacheServer = s
		result = append(result, server)
	}
	return result, nil
}

func (c *mqlCloudflareOneMcpPortalServer) tools() ([]any, error) {
	return c.capabilities("tool", mcpPortalTools(c.cacheServer))
}

func (c *mqlCloudflareOneMcpPortalServer) prompts() ([]any, error) {
	return c.capabilities("prompt", mcpPortalPrompts(c.cacheServer))
}

func (c *mqlCloudflareOneMcpPortalServer) capabilities(kind string, in []mcpPortalCapability) ([]any, error) {
	result := make([]any, 0, len(in))
	for _, item := range in {
		res, err := CreateResource(c.MqlRuntime, ResourceCloudflareOneMcpPortalCapability, map[string]*llx.RawData{
			"__id":          llx.StringData(c.__id + "/" + kind + "/" + item.Name),
			"name":          llx.StringData(item.Name),
			"enabled":       llx.BoolData(item.Enabled),
			"portalEnabled": llx.BoolDataPtr(item.PortalEnabled),
			"serverEnabled": llx.BoolDataPtr(item.ServerEnabled),
		})
		if err != nil {
			return nil, err
		}
		result = append(result, res)
	}
	return result, nil
}
