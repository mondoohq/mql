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
	if cached, ok := cachedResource[*mqlTfeVariableSet](runtime, "tfe.variableSet", s.ID); ok {
		return cached, nil
	}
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
	if cached, ok := cachedResource[*mqlTfePolicySet](runtime, "tfe.policySet", s.ID); ok {
		return cached, nil
	}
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
	mqlS.cachePolicyIDs = relationIDs(s.Policies, func(p *tfe.Policy) string { return p.ID })
	return mqlS, nil
}

type mqlTfePolicySetInternal struct {
	orgName           string
	cacheWorkspaceIDs []string
	cacheProjectIDs   []string
	cacheExcludedIDs  []string
	cachePolicyIDs    []string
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

func (r *mqlTfePolicySet) policies() ([]any, error) {
	if len(r.cachePolicyIDs) == 0 {
		return []any{}, nil
	}
	byID, err := memoIndex(r.MqlRuntime, "policies/"+r.orgName, func() ([]*tfe.Policy, error) {
		return listPolicies(r.MqlRuntime, r.orgName)
	}, func(p *tfe.Policy) string { return p.ID })
	if err != nil {
		return nil, err
	}
	out := make([]any, 0, len(r.cachePolicyIDs))
	for _, id := range r.cachePolicyIDs {
		p, ok := byID[id]
		if !ok {
			continue
		}
		res, err := newMqlTfePolicy(r.MqlRuntime, r.orgName, p)
		if err != nil {
			return nil, err
		}
		out = append(out, res)
	}
	return out, nil
}

func listPolicies(runtime *plugin.Runtime, org string) ([]*tfe.Policy, error) {
	client := tfeConn(runtime).Client()
	return memoList(runtime, "policies/"+org, func() ([]*tfe.Policy, error) {
		return paginate(func(opts tfe.ListOptions) ([]*tfe.Policy, *tfe.Pagination, error) {
			res, err := client.Policies.List(context.Background(), org, &tfe.PolicyListOptions{ListOptions: opts})
			if err != nil {
				return nil, nil, err
			}
			return res.Items, res.Pagination, nil
		})
	})
}

// policyBlocking reports whether an enforcement level stops a run with no
// override: hard-mandatory (Sentinel) and mandatory (OPA) do, advisory and
// soft-mandatory do not. It returns nil for a level it does not know.
func policyBlocking(level tfe.EnforcementLevel) *bool {
	var blocking bool
	switch level {
	case tfe.EnforcementHard, tfe.EnforcementMandatory:
		blocking = true
	case tfe.EnforcementAdvisory, tfe.EnforcementSoft:
		blocking = false
	default:
		return nil
	}
	return &blocking
}

func newMqlTfePolicy(runtime *plugin.Runtime, org string, p *tfe.Policy) (*mqlTfePolicy, error) {
	if cached, ok := cachedResource[*mqlTfePolicy](runtime, "tfe.policy", p.ID); ok {
		return cached, nil
	}
	res, err := CreateResource(runtime, "tfe.policy", map[string]*llx.RawData{
		"__id":             llx.StringData(p.ID),
		"id":               llx.StringData(p.ID),
		"name":             llx.StringData(p.Name),
		"description":      llx.StringData(p.Description),
		"kind":             llx.StringData(string(p.Kind)),
		"enforcementLevel": llx.StringData(string(p.EnforcementLevel)),
		"blocking":         llx.BoolDataPtr(policyBlocking(p.EnforcementLevel)),
		"policySetCount":   llx.IntData(p.PolicySetCount),
		"updatedAt":        llx.TimeDataPtr(timePtr(p.UpdatedAt)),
	})
	if err != nil {
		return nil, err
	}
	mqlP := res.(*mqlTfePolicy)
	mqlP.orgName = org
	return mqlP, nil
}

type mqlTfePolicyInternal struct {
	orgName string
}

func (r *mqlTfeOrganization) policies() ([]any, error) {
	policies, err := listPolicies(r.MqlRuntime, r.Name.Data)
	if err != nil {
		return nil, err
	}
	out := make([]any, 0, len(policies))
	for _, p := range policies {
		res, err := newMqlTfePolicy(r.MqlRuntime, r.Name.Data, p)
		if err != nil {
			return nil, err
		}
		out = append(out, res)
	}
	return out, nil
}

// policySets lists the organization's policy sets that name this policy.
func (r *mqlTfePolicy) policySets() ([]any, error) {
	sets, err := listPolicySets(r.MqlRuntime, r.orgName)
	if err != nil {
		return nil, err
	}
	out := []any{}
	for _, s := range sets {
		for _, p := range s.Policies {
			if p == nil || p.ID != r.Id.Data {
				continue
			}
			res, err := newMqlTfePolicySet(r.MqlRuntime, r.orgName, s)
			if err != nil {
				return nil, err
			}
			out = append(out, res)
			break
		}
	}
	return out, nil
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
	if cached, ok := cachedResource[*mqlTfeOauthClient](runtime, "tfe.oauthClient", c.ID); ok {
		return cached, nil
	}
	res, err := CreateResource(runtime, "tfe.oauthClient", map[string]*llx.RawData{
		"__id":                       llx.StringData(c.ID),
		"id":                         llx.StringData(c.ID),
		"name":                       llx.StringDataPtr(c.Name),
		"serviceProvider":            llx.StringData(string(c.ServiceProvider)),
		"serviceProviderDisplayName": llx.StringData(c.ServiceProviderName),
		"httpUrl":                    llx.StringData(urlWithoutUserinfo(c.HTTPURL)),
		"apiUrl":                     llx.StringData(urlWithoutUserinfo(c.APIURL)),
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
	if cached, ok := cachedResource[*mqlTfeSshKey](runtime, "tfe.sshKey", k.ID); ok {
		return cached, nil
	}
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
