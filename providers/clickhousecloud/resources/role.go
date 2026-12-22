// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"strconv"

	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/types"
)

type apiRole struct {
	ID        string      `json:"id"`
	Name      string      `json:"name"`
	Type      string      `json:"type"`
	Actors    []string    `json:"actors"`
	Policies  []apiPolicy `json:"policies"`
	CreatedAt string      `json:"createdAt"`
	UpdatedAt string      `json:"updatedAt"`
}

type apiPolicy struct {
	ID          string   `json:"id"`
	AllowDeny   string   `json:"allowDeny"`
	Permissions []string `json:"permissions"`
	Resources   []string `json:"resources"`
	Tags        struct {
		Grants []string `json:"grants"`
		RoleV2 string   `json:"roleV2"`
	} `json:"tags"`
}

// mqlClickhousecloudRoleInternal carries the organization the role was listed
// under. It is nil for a role known only from an assignment.
type mqlClickhousecloudRoleInternal struct {
	cacheOrg *mqlClickhousecloudOrganization
}

func roleID(orgID, id string) string {
	return orgID + "/role/" + id
}

// policyID keys a policy within its role. A policy without an ID is keyed by
// its position, so two of them never share a cache entry.
func policyID(orgID, role string, index int, p apiPolicy) string {
	key := p.ID
	if key == "" {
		key = "#" + strconv.Itoa(index)
	}
	return roleID(orgID, role) + "/policy/" + key
}

func (r *mqlClickhousecloudOrganization) roles() ([]any, error) {
	list, err := r.roleList.get(r.loadRoles)
	if err != nil {
		return nil, refusal(err)
	}
	return list, nil
}

func (r *mqlClickhousecloudOrganization) loadRoles() ([]any, error) {
	conn := clickhousecloudConn(r.MqlRuntime)
	roles, err := getAll[apiRole](conn, "/roles")
	if err != nil {
		return nil, err
	}

	orgID := conn.OrgID()
	list := []any{}
	for _, role := range roles {
		policies := make([]any, 0, len(role.Policies))
		for i, p := range role.Policies {
			res, err := CreateResource(r.MqlRuntime, "clickhousecloud.role.policy", map[string]*llx.RawData{
				"__id":           llx.StringData(policyID(orgID, role.ID, i, p)),
				"id":             llx.StringData(p.ID),
				"effect":         llx.StringData(p.AllowDeny),
				"permissions":    llx.ArrayData(toAnySlice(p.Permissions), types.String),
				"resources":      llx.ArrayData(toAnySlice(p.Resources), types.String),
				"sqlConsoleRole": optionalString(p.Tags.RoleV2),
				"databaseGrants": llx.ArrayData(toAnySlice(p.Tags.Grants), types.String),
			})
			if err != nil {
				return nil, err
			}
			policies = append(policies, res)
		}

		res, err := CreateResource(r.MqlRuntime, "clickhousecloud.role", map[string]*llx.RawData{
			"__id":      llx.StringData(roleID(orgID, role.ID)),
			"id":        llx.StringData(role.ID),
			"name":      llx.StringData(role.Name),
			"type":      llx.StringData(role.Type),
			"policies":  llx.ArrayData(policies, types.Resource("clickhousecloud.role.policy")),
			"actorIds":  llx.ArrayData(toAnySlice(role.Actors), types.String),
			"createdAt": timeData(role.CreatedAt),
			"updatedAt": timeData(role.UpdatedAt),
		})
		if err != nil {
			return nil, err
		}
		mqlRole := res.(*mqlClickhousecloudRole)
		mqlRole.cacheOrg = r
		list = append(list, mqlRole)
	}
	return list, nil
}

// resolveRoles maps role assignments to the organization's roles, which are
// read once. An assignment of a role the organization does not list becomes a
// role with only its id, name, and type set, so access is never hidden.
func (r *mqlClickhousecloudOrganization) resolveRoles(assigned []apiAssignedRole) ([]any, error) {
	if len(assigned) == 0 {
		return []any{}, nil
	}
	known, err := r.roleList.get(r.loadRoles)
	if err != nil {
		return nil, refusal(err)
	}
	byID := make(map[string]any, len(known))
	for _, item := range known {
		byID[item.(*mqlClickhousecloudRole).Id.Data] = item
	}

	orgID := clickhousecloudConn(r.MqlRuntime).OrgID()
	list := make([]any, 0, len(assigned))
	for _, a := range assigned {
		if role, ok := byID[a.RoleID]; ok {
			list = append(list, role)
			continue
		}
		key := a.RoleID
		if key == "" {
			key = "name/" + a.RoleName
		}
		res, err := CreateResource(r.MqlRuntime, "clickhousecloud.role", map[string]*llx.RawData{
			"__id":      llx.StringData(roleID(orgID, key)),
			"id":        optionalString(a.RoleID),
			"name":      llx.StringData(a.RoleName),
			"type":      optionalString(a.RoleType),
			"policies":  llx.NilData,
			"actorIds":  llx.NilData,
			"createdAt": llx.NilData,
			"updatedAt": llx.NilData,
		})
		if err != nil {
			return nil, err
		}
		list = append(list, res)
	}
	return list, nil
}

func (r *mqlClickhousecloudRole) members() ([]any, error) {
	if r.cacheOrg == nil {
		r.Members.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	members, err := r.cacheOrg.memberList.get(r.cacheOrg.loadMembers)
	if err != nil {
		return nil, refusal(err)
	}
	return pickActors(r.ActorIds.Data, members, func(item any) string {
		return "user/" + item.(*mqlClickhousecloudMember).UserId.Data
	}), nil
}

func (r *mqlClickhousecloudRole) apiKeys() ([]any, error) {
	if r.cacheOrg == nil {
		r.ApiKeys.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	keys, err := r.cacheOrg.apiKeyList.get(r.cacheOrg.loadAPIKeys)
	if err != nil {
		return nil, refusal(err)
	}
	return pickActors(r.ActorIds.Data, keys, func(item any) string {
		return "apiKey/" + item.(*mqlClickhousecloudApiKey).Id.Data
	}), nil
}

// pickActors returns the items whose actor ID is in actorIDs, in list order.
func pickActors(actorIDs []any, items []any, actorID func(item any) string) []any {
	wanted := make(map[string]bool, len(actorIDs))
	for _, raw := range actorIDs {
		if id, ok := raw.(string); ok {
			wanted[id] = true
		}
	}
	out := []any{}
	for _, item := range items {
		if wanted[actorID(item)] {
			out = append(out, item)
		}
	}
	return out
}
