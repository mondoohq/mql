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
)

// roles lists the administrative and application roles defined in the tenant.
func (a *mqlAuth0) roles() ([]any, error) {
	ctx := context.Background()
	page, err := a.conn().Client().Roles.List(ctx, &management.ListRolesRequestParameters{})
	list, err := collectPages(ctx, page, err)
	if err != nil {
		return nil, classifyAuth0Error(err, "read:roles")
	}

	all := make([]any, 0, len(list))
	for _, role := range list {
		r, err := newMqlAuth0Role(a.MqlRuntime, role)
		if err != nil {
			return nil, err
		}
		all = append(all, r)
	}
	return all, nil
}

// newMqlAuth0Role maps a single SDK role to its MQL resource.
func newMqlAuth0Role(runtime *plugin.Runtime, role *management.Role) (plugin.Resource, error) {
	r, err := CreateResource(runtime, "auth0.role", map[string]*llx.RawData{
		"id":          llx.StringDataPtr(role.ID),
		"name":        llx.StringDataPtr(role.Name),
		"description": llx.StringDataPtr(role.Description),
	})
	if err != nil {
		return nil, err
	}
	return r, nil
}

// permissions lists the resource-server scopes the role grants.
func (r *mqlAuth0Role) permissions() ([]any, error) {
	conn := r.MqlRuntime.Connection.(*connection.Auth0Connection)
	ctx := context.Background()

	page, err := conn.Client().Roles.Permissions.List(ctx, r.Id.Data, &management.ListRolePermissionsRequestParameters{})
	list, err := collectPages(ctx, page, err)
	if err != nil {
		return nil, classifyAuth0Error(err, "read:roles")
	}

	all := make([]any, 0, len(list))
	for _, p := range list {
		if p == nil {
			continue
		}
		all = append(all, rolePermission(p))
	}
	return all, nil
}

// rolePermission maps a role permission to the dict shape the permissions
// field carries.
func rolePermission(p *management.PermissionsResponsePayload) map[string]any {
	str := func(s *string) string {
		if s == nil {
			return ""
		}
		return *s
	}
	return map[string]any{
		"permissionName":           str(p.PermissionName),
		"resourceServerIdentifier": str(p.ResourceServerIdentifier),
		"resourceServerName":       str(p.ResourceServerName),
		"description":              str(p.Description),
	}
}

// users lists the accounts currently assigned this role. The listing returns
// only a summary of each user, so each is resolved by its ID to the full
// auth0.user.
func (r *mqlAuth0Role) users() ([]any, error) {
	conn := r.MqlRuntime.Connection.(*connection.Auth0Connection)
	ctx := context.Background()

	page, err := conn.Client().Roles.Users.List(ctx, r.Id.Data, &management.ListRoleUsersRequestParameters{})
	list, err := collectPages(ctx, page, err)
	if err != nil {
		return nil, classifyAuth0Error(err, "read:users")
	}

	all := []any{}
	for _, u := range list {
		if u == nil || u.UserID == nil || *u.UserID == "" {
			continue
		}
		res, err := NewResource(r.MqlRuntime, "auth0.user",
			map[string]*llx.RawData{"id": llx.StringData(*u.UserID)})
		if err != nil {
			log.Debug().Err(err).Str("user", *u.UserID).Msg("auth0> unable to resolve role member")
			continue
		}
		all = append(all, res)
	}
	return all, nil
}

func (r *mqlAuth0Role) id() (string, error) {
	return "auth0.role/" + r.Id.Data, nil
}
