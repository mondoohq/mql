// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"context"

	"github.com/auth0/go-auth0/v3/management"
	"github.com/rs/zerolog/log"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
)

// mqlAuth0GroupInternal caches the raw connection ID so the connection
// accessor can resolve it into a typed auth0.connection reference.
type mqlAuth0GroupInternal struct {
	cacheConnectionId *string
}

// groups lists the user groups defined in the tenant.
func (a *mqlAuth0) groups() ([]any, error) {
	ctx := context.Background()
	page, err := a.conn().Client().Groups.List(ctx, &management.ListGroupsRequestParameters{})
	list, err := collectPages(ctx, page, err)
	if err != nil {
		cerr := classifyAuth0Error(err, "read:groups")
		if !plugin.StructuredErrors() && isRefusal(cerr) {
			log.Debug().Err(err).Msg("auth0> groups are not readable; reporting null")
			return nil, nil
		}
		return nil, cerr
	}

	all := make([]any, 0, len(list))
	for _, g := range list {
		if g == nil || g.ID == nil || *g.ID == "" {
			continue
		}
		args, connectionID := groupArgs(g)
		r, err := CreateResource(a.MqlRuntime, "auth0.group", args)
		if err != nil {
			return nil, err
		}
		r.(*mqlAuth0Group).cacheConnectionId = connectionID
		all = append(all, r)
	}
	return all, nil
}

// groupArgs maps an SDK group to the MQL field values and the raw connection
// ID the connection accessor resolves. A group not tied to a connection has a
// nil connection ID.
func groupArgs(g *management.Group) (map[string]*llx.RawData, *string) {
	connectionID := g.ConnectionID
	if connectionID != nil && *connectionID == "" {
		connectionID = nil
	}
	return map[string]*llx.RawData{
		"id":         llx.StringDataPtr(g.ID),
		"name":       llx.StringDataPtr(g.Name),
		"externalId": llx.StringDataPtr(g.ExternalID),
		"tenantName": llx.StringDataPtr(g.TenantName),
		"createdAt":  llx.TimeDataPtr(g.CreatedAt),
		"updatedAt":  llx.TimeDataPtr(g.UpdatedAt),
	}, connectionID
}

// connection resolves the identity connection the group belongs to into a
// typed auth0.connection reference. Null for a group that is not tied to a
// connection.
func (g *mqlAuth0Group) connection() (*mqlAuth0Connection, error) {
	if g.cacheConnectionId == nil || *g.cacheConnectionId == "" {
		g.Connection.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	r, err := NewResource(g.MqlRuntime, "auth0.connection",
		map[string]*llx.RawData{"id": llx.StringDataPtr(g.cacheConnectionId)})
	if err != nil {
		return nil, err
	}
	return r.(*mqlAuth0Connection), nil
}

func (g *mqlAuth0Group) id() (string, error) {
	return "auth0.group/" + g.Id.Data, nil
}
