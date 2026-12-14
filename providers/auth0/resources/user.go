// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"context"
	"fmt"
	"strconv"

	"github.com/auth0/go-auth0/v3/management"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/auth0/connection"
	"go.mondoo.com/mql/types"
)

// users lists the accounts held in the tenant's database connections.
func (a *mqlAuth0) users() ([]any, error) {
	ctx := context.Background()
	page, err := a.conn().Client().Users.List(ctx, &management.ListUsersRequestParameters{})
	list, err := collectPages(ctx, page, err)
	if err != nil {
		return nil, classifyAuth0Error(err, "read:users")
	}

	all := make([]any, 0, len(list))
	for _, u := range list {
		r, err := newMqlAuth0User(a.MqlRuntime, u)
		if err != nil {
			return nil, err
		}
		all = append(all, r)
	}
	return all, nil
}

// newMqlAuth0User maps a single SDK user to its MQL resource.
func newMqlAuth0User(runtime *plugin.Runtime, u *management.UserResponseSchema) (plugin.Resource, error) {
	identities, err := userIdentities(u.Identities)
	if err != nil {
		return nil, err
	}

	var appMetadata, userMetadata any
	if u.AppMetadata != nil {
		appMetadata = *u.AppMetadata
	}
	if u.UserMetadata != nil {
		userMetadata = *u.UserMetadata
	}

	r, err := CreateResource(runtime, "auth0.user", map[string]*llx.RawData{
		"id":            llx.StringDataPtr(u.UserID),
		"email":         llx.StringDataPtr(u.Email),
		"emailVerified": llx.BoolDataPtr(u.EmailVerified),
		"name":          llx.StringDataPtr(u.Name),
		"username":      llx.StringDataPtr(u.Username),
		"phoneNumber":   llx.StringDataPtr(u.PhoneNumber),
		"phoneVerified": llx.BoolDataPtr(u.PhoneVerified),
		"blocked":       llx.BoolDataPtr(u.Blocked),
		"createdAt":     llx.TimeDataPtr(u.CreatedAt),
		"updatedAt":     llx.TimeDataPtr(u.UpdatedAt),
		"lastLogin":     llx.TimeDataPtr(u.LastLogin),
		"lastIp":        llx.StringDataPtr(u.LastIP),
		"loginsCount":   llx.IntDataPtr(u.LoginsCount),
		"multifactor":   llx.ArrayData(strList(u.Multifactor), types.String),
		"identities":    llx.ArrayData(identities, types.Dict),
		"appMetadata":   llx.DictData(appMetadata),
		"userMetadata":  llx.DictData(userMetadata),
	})
	if err != nil {
		return nil, err
	}
	return r, nil
}

// userIdentities renders the user's linked identities as the JSON objects the
// API returned. The identity's user_id is a string or a number depending on
// the provider; it is always reported as a string, as it always has been.
func userIdentities(ids []*management.UserIdentitySchema) ([]any, error) {
	res := make([]any, 0, len(ids))
	for _, id := range ids {
		if id == nil {
			continue
		}
		d, err := jsonDict(id)
		if err != nil {
			return nil, err
		}
		if id.UserID != nil {
			if id.UserID.String != "" {
				d["user_id"] = id.UserID.String
			} else {
				d["user_id"] = strconv.Itoa(id.UserID.Integer)
			}
		}
		res = append(res, d)
	}
	return res, nil
}

// initAuth0User resolves a user by its user ID on demand, for typed references
// (e.g. auth0.organization.members) and direct lookups.
func initAuth0User(runtime *plugin.Runtime, args map[string]*llx.RawData) (map[string]*llx.RawData, plugin.Resource, error) {
	// fast path: the caller already provided a fully populated resource
	if len(args) > 2 {
		return args, nil, nil
	}

	idArg, ok := args["id"]
	if !ok {
		return nil, nil, fmt.Errorf("auth0.user requires an id argument")
	}
	id, ok := idArg.Value.(string)
	if !ok || id == "" {
		return nil, nil, fmt.Errorf("auth0.user requires a valid id")
	}

	conn := runtime.Connection.(*connection.Auth0Connection)
	u, err := conn.Client().Users.Get(context.Background(), id, &management.GetUserRequestParameters{})
	if err != nil {
		return nil, nil, fmt.Errorf("auth0.user with id %q not found: %w", id, classifyAuth0Error(err, "read:users"))
	}

	user := management.UserResponseSchema(*u)
	res, err := newMqlAuth0User(runtime, &user)
	if err != nil {
		return nil, nil, err
	}
	return args, res, nil
}

// roles resolves the administrative and application roles granted to the user.
func (u *mqlAuth0User) roles() ([]any, error) {
	conn := u.MqlRuntime.Connection.(*connection.Auth0Connection)
	ctx := context.Background()

	page, err := conn.Client().Users.Roles.List(ctx, u.Id.Data, &management.ListUserRolesRequestParameters{})
	list, err := collectPages(ctx, page, err)
	if err != nil {
		return nil, classifyAuth0Error(err, "read:roles")
	}

	all := make([]any, 0, len(list))
	for _, role := range list {
		r, err := newMqlAuth0Role(u.MqlRuntime, role)
		if err != nil {
			return nil, err
		}
		all = append(all, r)
	}
	return all, nil
}

func (r *mqlAuth0User) id() (string, error) {
	return "auth0.user/" + r.Id.Data, nil
}
