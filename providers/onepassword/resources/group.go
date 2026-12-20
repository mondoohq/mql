// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"context"
	"fmt"

	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/onepassword/connection"
)

type mqlOnepasswordGroupInternal struct {
	cacheGroup connection.ScimGroup
}

func newMqlOnepasswordGroup(runtime *plugin.Runtime, g connection.ScimGroup) (*mqlOnepasswordGroup, error) {
	res, err := CreateResource(runtime, "onepassword.group", map[string]*llx.RawData{
		"__id":      llx.StringData(g.ID),
		"id":        llx.StringData(g.ID),
		"name":      llx.StringData(g.DisplayName),
		"createdAt": llx.TimeDataPtr(g.Meta.Created),
		"updatedAt": llx.TimeDataPtr(g.Meta.LastModified),
	})
	if err != nil {
		return nil, err
	}
	mg := res.(*mqlOnepasswordGroup)
	mg.cacheGroup = g
	return mg, nil
}

func initOnepasswordGroup(runtime *plugin.Runtime, args map[string]*llx.RawData) (map[string]*llx.RawData, plugin.Resource, error) {
	if len(args) > 2 {
		return args, nil, nil
	}
	id := stringArg(args, "id")
	if id == "" {
		return nil, nil, fmt.Errorf("onepassword.group requires an id")
	}
	groups, err := getConn(runtime).ListScimGroups(context.Background())
	if err != nil {
		return nil, nil, err
	}
	for _, g := range groups {
		if g.ID == id {
			mg, err := newMqlOnepasswordGroup(runtime, g)
			if err != nil {
				return nil, nil, err
			}
			return args, mg, nil
		}
	}
	return nil, nil, fmt.Errorf("onepassword.group with id %q not found", id)
}

// members resolves the group's members to users.
func (g *mqlOnepasswordGroup) members() ([]any, error) {
	conn := getConn(g.MqlRuntime)
	ctx := context.Background()
	scimUsers, err := conn.ScimUsers(ctx)
	if err != nil {
		return nil, err
	}
	users, err := conn.Users(ctx)
	if err != nil {
		return nil, err
	}
	members := connection.MemberUsers(g.cacheGroup, scimUsers, users)
	res := make([]any, 0, len(members))
	for _, u := range members {
		mu, err := newMqlOnepasswordUser(g.MqlRuntime, u)
		if err != nil {
			return nil, err
		}
		res = append(res, mu)
	}
	return res, nil
}
