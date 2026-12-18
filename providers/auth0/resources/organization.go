// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"context"

	"github.com/auth0/go-auth0/v3/management"
	"github.com/rs/zerolog/log"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/auth0/connection"
	"go.mondoo.com/mql/types"
)

// organizations lists every B2B organization defined in the tenant.
func (a *mqlAuth0) organizations() ([]any, error) {
	ctx := context.Background()
	page, err := a.conn().Client().Organizations.List(ctx, &management.ListOrganizationsRequestParameters{})
	list, err := collectPages(ctx, page, err)
	if err != nil {
		return nil, classifyAuth0Error(err, "read:organizations")
	}

	all := make([]any, 0, len(list))
	for _, o := range list {
		r, err := newMqlAuth0Organization(a.MqlRuntime, o)
		if err != nil {
			return nil, err
		}
		all = append(all, r)
	}
	return all, nil
}

// newMqlAuth0Organization maps a single SDK organization to its MQL resource.
func newMqlAuth0Organization(runtime *plugin.Runtime, o *management.Organization) (plugin.Resource, error) {
	var logoURL *string
	if o.Branding != nil {
		logoURL = o.Branding.LogoURL
	}

	r, err := CreateResource(runtime, "auth0.organization", map[string]*llx.RawData{
		"id":              llx.StringDataPtr(o.ID),
		"name":            llx.StringDataPtr(o.Name),
		"displayName":     llx.StringDataPtr(o.DisplayName),
		"brandingLogoUrl": llx.StringDataPtr(logoURL),
		"metadata":        llx.MapData(organizationMetadata(o.Metadata), types.String),
	})
	if err != nil {
		return nil, err
	}
	return r, nil
}

// organizationMetadata flattens the organization's metadata into a string map,
// leaving out keys whose value is null.
func organizationMetadata(m *management.OrganizationMetadata) map[string]any {
	res := map[string]any{}
	if m == nil {
		return res
	}
	for k, v := range *m {
		if v == nil {
			continue
		}
		res[k] = *v
	}
	return res
}

// connections resolves the identity connections enabled for this organization
// into typed auth0.connection references.
func (o *mqlAuth0Organization) connections() ([]any, error) {
	conn := o.MqlRuntime.Connection.(*connection.Auth0Connection)
	ctx := context.Background()

	// EnabledConnections reads /organizations/{id}/enabled_connections. The
	// Connections sub-client reads /organizations/{id}/connections, a different
	// endpoint.
	page, err := conn.Client().Organizations.EnabledConnections.List(ctx, o.Id.Data,
		&management.ListOrganizationConnectionsRequestParameters{})
	list, err := collectPages(ctx, page, err)
	if err != nil {
		return nil, classifyAuth0Error(err, "read:organization_connections")
	}

	result := []any{}
	for _, oc := range list {
		if oc == nil || oc.ConnectionID == nil {
			continue
		}
		r, err := NewResource(o.MqlRuntime, "auth0.connection",
			map[string]*llx.RawData{"id": llx.StringData(*oc.ConnectionID)})
		if err != nil {
			log.Debug().Err(err).Str("connection", *oc.ConnectionID).Msg("auth0> unable to resolve organization connection")
			continue
		}
		result = append(result, r)
	}
	return result, nil
}

// members resolves the users who belong to this organization into typed
// auth0.user references.
func (o *mqlAuth0Organization) members() ([]any, error) {
	conn := o.MqlRuntime.Connection.(*connection.Auth0Connection)
	ctx := context.Background()

	page, err := conn.Client().Organizations.Members.List(ctx, o.Id.Data,
		&management.ListOrganizationMembersRequestParameters{})
	list, err := collectPages(ctx, page, err)
	if err != nil {
		return nil, classifyAuth0Error(err, "read:organization_members")
	}

	result := []any{}
	for _, m := range list {
		if m == nil || m.UserID == nil {
			continue
		}
		r, err := NewResource(o.MqlRuntime, "auth0.user",
			map[string]*llx.RawData{"id": llx.StringData(*m.UserID)})
		if err != nil {
			log.Debug().Err(err).Str("user", *m.UserID).Msg("auth0> unable to resolve organization member")
			continue
		}
		result = append(result, r)
	}
	return result, nil
}

func (o *mqlAuth0Organization) id() (string, error) {
	return "auth0.organization/" + o.Id.Data, nil
}
