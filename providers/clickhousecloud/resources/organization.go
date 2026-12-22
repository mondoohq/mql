// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"encoding/json"
	"fmt"
	"sync"

	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/clickhousecloud/connection"
	"go.mondoo.com/mql/types"
)

func initClickhousecloudOrganization(runtime *plugin.Runtime, args map[string]*llx.RawData) (map[string]*llx.RawData, plugin.Resource, error) {
	if len(args) > 2 {
		return args, nil, nil
	}

	conn := clickhousecloudConn(runtime)
	var org struct {
		ID        string `json:"id"`
		Name      string `json:"name"`
		CreatedAt string `json:"createdAt"`
	}
	if err := conn.Get(conn.Context(), "", &org); err != nil {
		return nil, nil, fmt.Errorf("clickhousecloud: cannot read organization: %w", err)
	}

	args["__id"] = llx.StringData(connection.NewClickhousecloudOrgIdentifier(conn.OrgID()))
	args["id"] = llx.StringData(conn.OrgID())
	args["name"] = llx.StringData(org.Name)
	args["createdAt"] = timeData(org.CreatedAt)
	return args, nil, nil
}

// mqlClickhousecloudOrganizationInternal keeps the lists that roles, members,
// API keys, and invitations resolve each other from, so each is read once.
type mqlClickhousecloudOrganizationInternal struct {
	memberList cachedList
	apiKeyList cachedList
	roleList   cachedList
}

// cachedList runs its loader once and keeps the result, including a refusal.
type cachedList struct {
	once  sync.Once
	items []any
	err   error
}

func (c *cachedList) get(load func() ([]any, error)) ([]any, error) {
	c.once.Do(func() { c.items, c.err = load() })
	return c.items, c.err
}

type apiMember struct {
	UserID        string             `json:"userId"`
	Name          string             `json:"name"`
	Email         string             `json:"email"`
	Role          string             `json:"role"`
	JoinedAt      string             `json:"joinedAt"`
	AssignedRoles *[]apiAssignedRole `json:"assignedRoles"`
}

type mqlClickhousecloudMemberInternal struct {
	cacheOrg           *mqlClickhousecloudOrganization
	cacheAssignedRoles *[]apiAssignedRole
}

func (r *mqlClickhousecloudOrganization) members() ([]any, error) {
	list, err := r.memberList.get(r.loadMembers)
	return listOrV13Empty(list, err)
}

func (r *mqlClickhousecloudOrganization) loadMembers() ([]any, error) {
	conn := clickhousecloudConn(r.MqlRuntime)
	var members []apiMember
	if err := conn.Get(conn.Context(), "/members", &members); err != nil {
		return nil, err
	}

	orgID := conn.OrgID()
	list := []any{}
	for _, m := range members {
		res, err := CreateResource(r.MqlRuntime, "clickhousecloud.member", map[string]*llx.RawData{
			"__id":     llx.StringData(orgID + "/member/" + m.UserID),
			"userId":   llx.StringData(m.UserID),
			"email":    llx.StringData(m.Email),
			"name":     llx.StringData(m.Name),
			"role":     llx.StringData(m.Role),
			"joinedAt": timeData(m.JoinedAt),
		})
		if err != nil {
			return nil, err
		}
		member := res.(*mqlClickhousecloudMember)
		member.cacheOrg = r
		member.cacheAssignedRoles = m.AssignedRoles
		list = append(list, member)
	}
	return list, nil
}

func (r *mqlClickhousecloudMember) assignedRoles() ([]any, error) {
	if r.cacheAssignedRoles == nil {
		r.AssignedRoles.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	return r.cacheOrg.resolveRoles(*r.cacheAssignedRoles)
}

// apiAssignedRole is a role assignment as returned for keys, members, and
// invitations.
type apiAssignedRole struct {
	RoleID   string `json:"roleId"`
	RoleName string `json:"roleName"`
	RoleType string `json:"roleType"`
}

type apiKey struct {
	ID            string             `json:"id"`
	Name          string             `json:"name"`
	State         string             `json:"state"`
	AssignedRoles *[]apiAssignedRole `json:"assignedRoles"`
	ExpireAt      string             `json:"expireAt"`
	UsedAt        string             `json:"usedAt"`
	CreatedAt     string             `json:"createdAt"`
}

type mqlClickhousecloudApiKeyInternal struct {
	cacheOrg           *mqlClickhousecloudOrganization
	cacheAssignedRoles *[]apiAssignedRole
}

func (r *mqlClickhousecloudOrganization) apiKeys() ([]any, error) {
	list, err := r.apiKeyList.get(r.loadAPIKeys)
	return listOrV13Empty(list, err)
}

func (r *mqlClickhousecloudOrganization) loadAPIKeys() ([]any, error) {
	keys, err := getAll[apiKey](clickhousecloudConn(r.MqlRuntime), "/keys")
	if err != nil {
		return nil, err
	}

	orgID := clickhousecloudConn(r.MqlRuntime).OrgID()
	list := []any{}
	for _, k := range keys {
		var assigned []apiAssignedRole
		if k.AssignedRoles != nil {
			assigned = *k.AssignedRoles
		}
		res, err := CreateResource(r.MqlRuntime, "clickhousecloud.apiKey", map[string]*llx.RawData{
			"__id":         llx.StringData(orgID + "/key/" + k.ID),
			"id":           llx.StringData(k.ID),
			"name":         llx.StringData(k.Name),
			"state":        llx.StringData(k.State),
			"roles":        llx.ArrayData(toAnySlice(roleNames(assigned)), types.String),
			"neverExpires": llx.BoolData(k.ExpireAt == ""),
			"expiresAt":    timeData(k.ExpireAt),
			"usedAt":       timeData(k.UsedAt),
			"createdAt":    timeData(k.CreatedAt),
		})
		if err != nil {
			return nil, err
		}
		key := res.(*mqlClickhousecloudApiKey)
		key.cacheOrg = r
		key.cacheAssignedRoles = k.AssignedRoles
		list = append(list, key)
	}
	return list, nil
}

func (r *mqlClickhousecloudApiKey) assignedRoles() ([]any, error) {
	if r.cacheAssignedRoles == nil {
		r.AssignedRoles.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	return r.cacheOrg.resolveRoles(*r.cacheAssignedRoles)
}

// listOrV13Empty classifies a refused member or API key list. Those lists
// shipped as empty for a refusal, which stays the answer until structured
// errors are turned on.
func listOrV13Empty(list []any, err error) ([]any, error) {
	if err == nil {
		return list, nil
	}
	if !plugin.StructuredErrors() && connection.IsPermissionError(err) {
		return []any{}, nil
	}
	return nil, refusal(err)
}

// getAll reads every page of a cursor-paged list endpoint.
func getAll[T any](conn *connection.ClickhousecloudConnection, path string) ([]T, error) {
	var all []T
	err := conn.GetPages(conn.Context(), path, func(result json.RawMessage) error {
		var page []T
		if err := json.Unmarshal(result, &page); err != nil {
			return fmt.Errorf("clickhousecloud: cannot decode %s: %w", path, err)
		}
		all = append(all, page...)
		return nil
	})
	return all, err
}

// roleNames extracts the role names from a set of assigned roles.
func roleNames(roles []apiAssignedRole) []string {
	out := make([]string, 0, len(roles))
	for _, r := range roles {
		if r.RoleName != "" {
			out = append(out, r.RoleName)
		}
	}
	return out
}
