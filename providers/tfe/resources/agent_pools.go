// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"context"

	"github.com/hashicorp/go-tfe"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
)

func listAgentPools(runtime *plugin.Runtime, org string) ([]*tfe.AgentPool, error) {
	client := tfeConn(runtime).Client()
	return memoList(runtime, "agentPools/"+org, func() ([]*tfe.AgentPool, error) {
		return paginate(func(opts tfe.ListOptions) ([]*tfe.AgentPool, *tfe.Pagination, error) {
			res, err := client.AgentPools.List(context.Background(), org, &tfe.AgentPoolListOptions{ListOptions: opts})
			if err != nil {
				return nil, nil, err
			}
			return res.Items, res.Pagination, nil
		})
	})
}

func newMqlTfeAgentPool(runtime *plugin.Runtime, org string, p *tfe.AgentPool) (*mqlTfeAgentPool, error) {
	if cached, ok := cachedResource[*mqlTfeAgentPool](runtime, "tfe.agentPool", p.ID); ok {
		return cached, nil
	}
	res, err := CreateResource(runtime, "tfe.agentPool", map[string]*llx.RawData{
		"__id":               llx.StringData(p.ID),
		"id":                 llx.StringData(p.ID),
		"name":               llx.StringData(p.Name),
		"agentCount":         llx.IntData(p.AgentCount),
		"organizationScoped": llx.BoolData(p.OrganizationScoped),
		"createdAt":          llx.TimeDataPtr(timePtr(p.CreatedAt)),
	})
	if err != nil {
		return nil, err
	}
	mqlP := res.(*mqlTfeAgentPool)
	mqlP.orgName = org
	mqlP.cacheWorkspaceIDs = relationIDs(p.Workspaces, func(w *tfe.Workspace) string { return w.ID })
	mqlP.cacheAllowedWorkspaceIDs = relationIDs(p.AllowedWorkspaces, func(w *tfe.Workspace) string { return w.ID })
	mqlP.cacheAllowedProjectIDs = relationIDs(p.AllowedProjects, func(p *tfe.Project) string { return p.ID })
	mqlP.cacheExcludedWorkspaceIDs = relationIDs(p.ExcludedWorkspaces, func(w *tfe.Workspace) string { return w.ID })
	return mqlP, nil
}

type mqlTfeAgentPoolInternal struct {
	orgName                   string
	cacheWorkspaceIDs         []string
	cacheAllowedWorkspaceIDs  []string
	cacheAllowedProjectIDs    []string
	cacheExcludedWorkspaceIDs []string
}

// agentPoolByID resolves an agent pool through the organization's pool list,
// or returns nil when the pool is not in it.
func agentPoolByID(runtime *plugin.Runtime, org, id string) (*mqlTfeAgentPool, error) {
	if id == "" {
		return nil, nil
	}
	if cached, ok := cachedResource[*mqlTfeAgentPool](runtime, "tfe.agentPool", id); ok {
		return cached, nil
	}
	index, err := memoIndex(runtime, "agentPools/"+org, func() ([]*tfe.AgentPool, error) {
		return listAgentPools(runtime, org)
	}, func(p *tfe.AgentPool) string { return p.ID })
	if err != nil {
		return nil, err
	}
	p, ok := index[id]
	if !ok {
		return nil, nil
	}
	return newMqlTfeAgentPool(runtime, org, p)
}

func (r *mqlTfeAgentPool) workspaces() ([]any, error) {
	return workspacesByIDs(r.MqlRuntime, r.orgName, r.cacheWorkspaceIDs)
}

func (r *mqlTfeAgentPool) allowedWorkspaces() ([]any, error) {
	return workspacesByIDs(r.MqlRuntime, r.orgName, r.cacheAllowedWorkspaceIDs)
}

func (r *mqlTfeAgentPool) allowedProjects() ([]any, error) {
	return projectsByIDs(r.MqlRuntime, r.orgName, r.cacheAllowedProjectIDs)
}

func (r *mqlTfeAgentPool) excludedWorkspaces() ([]any, error) {
	return workspacesByIDs(r.MqlRuntime, r.orgName, r.cacheExcludedWorkspaceIDs)
}

func (r *mqlTfeOrganization) agentPools() ([]any, error) {
	pools, err := listAgentPools(r.MqlRuntime, r.Name.Data)
	if err != nil {
		return nil, err
	}
	out := make([]any, 0, len(pools))
	for _, p := range pools {
		res, err := newMqlTfeAgentPool(r.MqlRuntime, r.Name.Data, p)
		if err != nil {
			return nil, err
		}
		out = append(out, res)
	}
	return out, nil
}

func (r *mqlTfeOrganization) defaultAgentPool() (*mqlTfeAgentPool, error) {
	p, err := agentPoolByID(r.MqlRuntime, r.Name.Data, r.cacheDefaultAgentPoolID)
	if err != nil {
		return nil, err
	}
	if p == nil {
		setNull(&r.DefaultAgentPool)
	}
	return p, nil
}

func (r *mqlTfeWorkspace) agentPool() (*mqlTfeAgentPool, error) {
	p, err := agentPoolByID(r.MqlRuntime, r.orgName, r.cacheAgentPoolID)
	if err != nil {
		return nil, err
	}
	if p == nil {
		setNull(&r.AgentPool)
	}
	return p, nil
}
