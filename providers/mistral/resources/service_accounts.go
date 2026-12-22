// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"context"
	"sync"

	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/mistral/internal/mistralai"
)

// mqlMistralInternal caches the roles each workspace offers, so resolving the
// roles of every service account costs one catalog call per workspace.
type mqlMistralInternal struct {
	rolesLock        sync.Mutex
	rolesByWorkspace map[string]map[string]mistralai.WorkspaceRole
}

func (r *mqlMistral) serviceAccounts() ([]any, error) {
	accounts, err := mistralConn(r.MqlRuntime).Client().ListServiceAccounts(context.Background())
	if err != nil {
		return refusedList(err)
	}

	res := make([]any, 0, len(accounts))
	for _, a := range accounts {
		mqlAccount, err := CreateResource(r.MqlRuntime, "mistral.serviceAccount", map[string]*llx.RawData{
			"__id":        llx.StringData(a.ID),
			"id":          llx.StringData(a.ID),
			"name":        llx.StringData(a.Name),
			"description": llx.StringDataPtr(a.Description),
			"workspaceId": llx.StringData(a.WorkspaceID),
			"kind":        llx.StringDataPtr(a.Kind),
			"ownerType":   llx.StringDataPtr(a.OwnerType),
			"ownerId":     llx.StringDataPtr(a.OwnerID),
			"suspendedAt": llx.TimeDataPtr(a.SuspendedAt),
			"createdAt":   llx.TimeDataPtr(a.CreatedAt),
			"updatedAt":   llx.TimeDataPtr(a.UpdatedAt),
		})
		if err != nil {
			return nil, err
		}
		res = append(res, mqlAccount)
	}
	return res, nil
}

// workspaceRoles returns the roles a workspace offers, keyed by role id,
// fetching them once per workspace.
func (r *mqlMistral) workspaceRoles(workspaceID string) (map[string]mistralai.WorkspaceRole, error) {
	r.rolesLock.Lock()
	defer r.rolesLock.Unlock()
	if roles, ok := r.rolesByWorkspace[workspaceID]; ok {
		return roles, nil
	}

	list, err := mistralConn(r.MqlRuntime).Client().ListAssignableRoles(context.Background(), workspaceID)
	if err != nil {
		return nil, err
	}
	roles := make(map[string]mistralai.WorkspaceRole, len(list))
	for _, role := range list {
		roles[role.UUID] = role
	}
	if r.rolesByWorkspace == nil {
		r.rolesByWorkspace = map[string]map[string]mistralai.WorkspaceRole{}
	}
	r.rolesByWorkspace[workspaceID] = roles
	return roles, nil
}

func (r *mqlMistralServiceAccount) id() (string, error) {
	return r.Id.Data, nil
}

func (r *mqlMistralServiceAccount) ownerServiceAccount() (*mqlMistralServiceAccount, error) {
	var found []any
	if r.OwnerType.Data == mistralai.PrincipalTypeServiceAccount && r.OwnerId.Data != "" {
		root, err := rootResource(r.MqlRuntime)
		if err != nil {
			return nil, err
		}
		list := root.GetServiceAccounts()
		if list.Error != nil {
			return nil, list.Error
		}
		found = pickByID(list.Data, []string{r.OwnerId.Data}, func(a *mqlMistralServiceAccount) string { return a.Id.Data })
	}
	if len(found) == 0 {
		r.OwnerServiceAccount.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	return found[0].(*mqlMistralServiceAccount), nil
}

func (r *mqlMistralServiceAccount) roles() ([]any, error) {
	ids, err := mistralConn(r.MqlRuntime).Client().ListServiceAccountRoleIDs(context.Background(), r.Id.Data)
	if err != nil {
		return refusedList(err)
	}
	if len(ids) == 0 {
		return []any{}, nil
	}

	root, err := rootResource(r.MqlRuntime)
	if err != nil {
		return nil, err
	}
	catalog, err := root.workspaceRoles(r.WorkspaceId.Data)
	if err != nil {
		return nil, refusal(err)
	}

	res := make([]any, 0, len(ids))
	for _, id := range ids {
		role, err := CreateResource(r.MqlRuntime, "mistral.role", roleArgs(id, catalog))
		if err != nil {
			return nil, err
		}
		res = append(res, role)
	}
	return res, nil
}

// roleArgs builds a held role from the workspace's role catalog. A role the
// catalog no longer offers keeps its id; its name, description and custom
// flag are null rather than invented.
func roleArgs(id string, catalog map[string]mistralai.WorkspaceRole) map[string]*llx.RawData {
	args := map[string]*llx.RawData{
		"__id":         llx.StringData(id),
		"id":           llx.StringData(id),
		"name":         llx.NilData,
		"description":  llx.NilData,
		"isCustomRole": llx.NilData,
	}
	if role, ok := catalog[id]; ok {
		args["name"] = llx.StringData(role.Name)
		args["description"] = llx.StringData(role.Description)
		args["isCustomRole"] = llx.BoolData(role.IsCustomRole)
	}
	return args
}

func (r *mqlMistralRole) id() (string, error) {
	return r.Id.Data, nil
}
