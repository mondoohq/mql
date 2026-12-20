// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"context"

	"github.com/hashicorp/go-tfe"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
)

func listVariableSets(runtime *plugin.Runtime, org string) ([]*tfe.VariableSet, error) {
	client := tfeConn(runtime).Client()
	return memoList(runtime, "variableSets/"+org, func() ([]*tfe.VariableSet, error) {
		return paginate(func(opts tfe.ListOptions) ([]*tfe.VariableSet, *tfe.Pagination, error) {
			res, err := client.VariableSets.List(context.Background(), org, &tfe.VariableSetListOptions{
				ListOptions: opts,
				Include:     string(tfe.VariableSetWorkspaces) + "," + string(tfe.VariableSetProjects),
			})
			if err != nil {
				return nil, nil, err
			}
			return res.Items, res.Pagination, nil
		})
	})
}

func newMqlTfeVariableSet(runtime *plugin.Runtime, org string, s *tfe.VariableSet) (*mqlTfeVariableSet, error) {
	res, err := CreateResource(runtime, "tfe.variableSet", map[string]*llx.RawData{
		"__id":        llx.StringData(s.ID),
		"id":          llx.StringData(s.ID),
		"name":        llx.StringData(s.Name),
		"description": llx.StringData(s.Description),
		"global":      llx.BoolData(s.Global),
		"priority":    llx.BoolData(s.Priority),
	})
	if err != nil {
		return nil, err
	}
	mqlS := res.(*mqlTfeVariableSet)
	mqlS.orgName = org
	mqlS.cacheWorkspaceIDs = relationIDs(s.Workspaces, func(w *tfe.Workspace) string { return w.ID })
	mqlS.cacheProjectIDs = relationIDs(s.Projects, func(p *tfe.Project) string { return p.ID })
	return mqlS, nil
}

type mqlTfeVariableSetInternal struct {
	orgName           string
	cacheWorkspaceIDs []string
	cacheProjectIDs   []string
}

func (r *mqlTfeVariableSet) workspaces() ([]any, error) {
	return workspacesByIDs(r.MqlRuntime, r.orgName, r.cacheWorkspaceIDs)
}

func (r *mqlTfeVariableSet) projects() ([]any, error) {
	return projectsByIDs(r.MqlRuntime, r.orgName, r.cacheProjectIDs)
}

func (r *mqlTfeVariableSet) variables() ([]any, error) {
	client := tfeConn(r.MqlRuntime).Client()
	vars, err := paginate(func(opts tfe.ListOptions) ([]*tfe.VariableSetVariable, *tfe.Pagination, error) {
		res, err := client.VariableSetVariables.List(context.Background(), r.Id.Data, &tfe.VariableSetVariableListOptions{ListOptions: opts})
		if err != nil {
			return nil, nil, err
		}
		return res.Items, res.Pagination, nil
	})
	if err != nil {
		return nil, err
	}
	out := make([]any, 0, len(vars))
	for _, v := range vars {
		res, err := newMqlTfeVariable(r.MqlRuntime, v.ID, v.Key, v.Category, v.HCL, v.Sensitive, v.Description)
		if err != nil {
			return nil, err
		}
		out = append(out, res)
	}
	return out, nil
}

func listPolicySets(runtime *plugin.Runtime, org string) ([]*tfe.PolicySet, error) {
	client := tfeConn(runtime).Client()
	return memoList(runtime, "policySets/"+org, func() ([]*tfe.PolicySet, error) {
		return paginate(func(opts tfe.ListOptions) ([]*tfe.PolicySet, *tfe.Pagination, error) {
			res, err := client.PolicySets.List(context.Background(), org, &tfe.PolicySetListOptions{
				ListOptions: opts,
				Include: []tfe.PolicySetIncludeOpt{
					tfe.PolicySetWorkspaces,
					tfe.PolicySetProjects,
					tfe.PolicySetWorkspaceExclusions,
				},
			})
			if err != nil {
				return nil, nil, err
			}
			return res.Items, res.Pagination, nil
		})
	})
}

// policySetAppliesTo reports whether a policy set enforces on a workspace:
// globally, through the workspace's project, or directly, unless the
// workspace is excluded.
func policySetAppliesTo(s *tfe.PolicySet, workspaceID, projectID string) bool {
	for _, w := range s.WorkspaceExclusions {
		if w != nil && w.ID == workspaceID {
			return false
		}
	}
	if s.Global {
		return true
	}
	for _, w := range s.Workspaces {
		if w != nil && w.ID == workspaceID {
			return true
		}
	}
	if projectID == "" {
		return false
	}
	for _, p := range s.Projects {
		if p != nil && p.ID == projectID {
			return true
		}
	}
	return false
}

func newMqlTfePolicySet(runtime *plugin.Runtime, org string, s *tfe.PolicySet) (*mqlTfePolicySet, error) {
	var vcsRepo map[string]any
	if s.VCSRepo != nil {
		vcsRepo = vcsRepoDict(s.VCSRepo)
		// The workspace-only keys carry nothing for a policy set.
		delete(vcsRepo, "tagsRegex")
		delete(vcsRepo, "repositoryHttpUrl")
	}
	res, err := CreateResource(runtime, "tfe.policySet", map[string]*llx.RawData{
		"__id":              llx.StringData(s.ID),
		"id":                llx.StringData(s.ID),
		"name":              llx.StringData(s.Name),
		"description":       llx.StringData(s.Description),
		"kind":              llx.StringData(string(s.Kind)),
		"global":            llx.BoolData(s.Global),
		"overridable":       llx.BoolDataPtr(s.Overridable),
		"agentEnabled":      llx.BoolData(s.AgentEnabled),
		"policyToolVersion": llx.StringData(s.PolicyToolVersion),
		"policiesPath":      llx.StringData(s.PoliciesPath),
		"policyCount":       llx.IntData(s.PolicyCount),
		"workspaceCount":    llx.IntData(s.WorkspaceCount),
		"projectCount":      llx.IntData(s.ProjectCount),
		"vcsRepo":           dictData(vcsRepo),
		"createdAt":         llx.TimeDataPtr(timePtr(s.CreatedAt)),
		"updatedAt":         llx.TimeDataPtr(timePtr(s.UpdatedAt)),
	})
	if err != nil {
		return nil, err
	}
	mqlS := res.(*mqlTfePolicySet)
	mqlS.orgName = org
	mqlS.cacheWorkspaceIDs = relationIDs(s.Workspaces, func(w *tfe.Workspace) string { return w.ID })
	mqlS.cacheProjectIDs = relationIDs(s.Projects, func(p *tfe.Project) string { return p.ID })
	mqlS.cacheExcludedIDs = relationIDs(s.WorkspaceExclusions, func(w *tfe.Workspace) string { return w.ID })
	return mqlS, nil
}

type mqlTfePolicySetInternal struct {
	orgName           string
	cacheWorkspaceIDs []string
	cacheProjectIDs   []string
	cacheExcludedIDs  []string
}

func (r *mqlTfePolicySet) workspaces() ([]any, error) {
	return workspacesByIDs(r.MqlRuntime, r.orgName, r.cacheWorkspaceIDs)
}

func (r *mqlTfePolicySet) projects() ([]any, error) {
	return projectsByIDs(r.MqlRuntime, r.orgName, r.cacheProjectIDs)
}

func (r *mqlTfePolicySet) excludedWorkspaces() ([]any, error) {
	return workspacesByIDs(r.MqlRuntime, r.orgName, r.cacheExcludedIDs)
}

func listOAuthClients(runtime *plugin.Runtime, org string) ([]*tfe.OAuthClient, error) {
	client := tfeConn(runtime).Client()
	return memoList(runtime, "oauthClients/"+org, func() ([]*tfe.OAuthClient, error) {
		return paginate(func(opts tfe.ListOptions) ([]*tfe.OAuthClient, *tfe.Pagination, error) {
			res, err := client.OAuthClients.List(context.Background(), org, &tfe.OAuthClientListOptions{ListOptions: opts})
			if err != nil {
				return nil, nil, err
			}
			return res.Items, res.Pagination, nil
		})
	})
}

func newMqlTfeOauthClient(runtime *plugin.Runtime, c *tfe.OAuthClient) (*mqlTfeOauthClient, error) {
	// Key, Secret and RSAPublicKey are never passed on.
	res, err := CreateResource(runtime, "tfe.oauthClient", map[string]*llx.RawData{
		"__id":                       llx.StringData(c.ID),
		"id":                         llx.StringData(c.ID),
		"name":                       llx.StringDataPtr(c.Name),
		"serviceProvider":            llx.StringData(string(c.ServiceProvider)),
		"serviceProviderDisplayName": llx.StringData(c.ServiceProviderName),
		"httpUrl":                    llx.StringData(c.HTTPURL),
		"apiUrl":                     llx.StringData(c.APIURL),
		"organizationScoped":         llx.BoolDataPtr(c.OrganizationScoped),
		"createdAt":                  llx.TimeDataPtr(timePtr(c.CreatedAt)),
	})
	if err != nil {
		return nil, err
	}
	return res.(*mqlTfeOauthClient), nil
}

func listSSHKeys(runtime *plugin.Runtime, org string) ([]*tfe.SSHKey, error) {
	client := tfeConn(runtime).Client()
	return memoList(runtime, "sshKeys/"+org, func() ([]*tfe.SSHKey, error) {
		return paginate(func(opts tfe.ListOptions) ([]*tfe.SSHKey, *tfe.Pagination, error) {
			res, err := client.SSHKeys.List(context.Background(), org, &tfe.SSHKeyListOptions{ListOptions: opts})
			if err != nil {
				return nil, nil, err
			}
			return res.Items, res.Pagination, nil
		})
	})
}

func newMqlTfeSshKey(runtime *plugin.Runtime, k *tfe.SSHKey) (*mqlTfeSshKey, error) {
	res, err := CreateResource(runtime, "tfe.sshKey", map[string]*llx.RawData{
		"__id": llx.StringData(k.ID),
		"id":   llx.StringData(k.ID),
		"name": llx.StringData(k.Name),
	})
	if err != nil {
		return nil, err
	}
	return res.(*mqlTfeSshKey), nil
}
