// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"context"

	"github.com/hashicorp/go-tfe"
	"github.com/hashicorp/jsonapi"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/types"
)

func listProjects(runtime *plugin.Runtime, org string) ([]*tfe.Project, error) {
	client := tfeConn(runtime).Client()
	return memoList(runtime, "projects/"+org, func() ([]*tfe.Project, error) {
		return paginate(func(opts tfe.ListOptions) ([]*tfe.Project, *tfe.Pagination, error) {
			res, err := client.Projects.List(context.Background(), org, &tfe.ProjectListOptions{ListOptions: opts})
			if err != nil {
				return nil, nil, err
			}
			return res.Items, res.Pagination, nil
		})
	})
}

// nullableAttr returns the value of a JSON:API attribute that may be absent
// or null, as a pointer that is nil in both cases.
func nullableAttr[T any](a jsonapi.NullableAttr[T]) *T {
	if !a.IsSpecified() || a.IsNull() {
		return nil
	}
	v, err := a.Get()
	if err != nil {
		return nil
	}
	return &v
}

func newMqlTfeProject(runtime *plugin.Runtime, org string, p *tfe.Project) (*mqlTfeProject, error) {
	if cached, ok := cachedResource[*mqlTfeProject](runtime, "tfe.project", p.ID); ok {
		return cached, nil
	}
	autoDestroy := nullableAttr(p.AutoDestroyActivityDuration)
	res, err := CreateResource(runtime, "tfe.project", map[string]*llx.RawData{
		"__id":                        llx.StringData(p.ID),
		"id":                          llx.StringData(p.ID),
		"name":                        llx.StringData(p.Name),
		"description":                 llx.StringData(p.Description),
		"defaultExecutionMode":        llx.StringData(p.DefaultExecutionMode),
		"autoDestroyActivityDuration": llx.StringDataPtr(autoDestroy),
	})
	if err != nil {
		return nil, err
	}
	mqlP := res.(*mqlTfeProject)
	mqlP.orgName = org
	return mqlP, nil
}

type mqlTfeProjectInternal struct {
	orgName string
}

// projectByID resolves a project through the organization's project list,
// or returns nil when the project is not in it.
func projectByID(runtime *plugin.Runtime, org, id string) (*mqlTfeProject, error) {
	if id == "" {
		return nil, nil
	}
	if cached, ok := cachedResource[*mqlTfeProject](runtime, "tfe.project", id); ok {
		return cached, nil
	}
	index, err := memoIndex(runtime, "projects/"+org, func() ([]*tfe.Project, error) {
		return listProjects(runtime, org)
	}, func(p *tfe.Project) string { return p.ID })
	if err != nil {
		return nil, err
	}
	p, ok := index[id]
	if !ok {
		return nil, nil
	}
	return newMqlTfeProject(runtime, org, p)
}

func projectsByIDs(runtime *plugin.Runtime, org string, ids []string) ([]any, error) {
	out := make([]any, 0, len(ids))
	for _, id := range ids {
		p, err := projectByID(runtime, org, id)
		if err != nil {
			return nil, err
		}
		if p != nil {
			out = append(out, p)
		}
	}
	return out, nil
}

func (r *mqlTfeProject) workspaces() ([]any, error) {
	workspaces, err := listWorkspaces(r.MqlRuntime, r.orgName)
	if err != nil {
		return nil, err
	}
	out := []any{}
	for _, w := range workspaces {
		if w.Project == nil || w.Project.ID != r.Id.Data {
			continue
		}
		res, err := newMqlTfeWorkspace(r.MqlRuntime, r.orgName, w)
		if err != nil {
			return nil, err
		}
		out = append(out, res)
	}
	return out, nil
}

// listProjectTeamAccess lists the team access entries of one project, once
// per connection, so a project's teamAccess and a team's projectAccess share
// the request.
func listProjectTeamAccess(runtime *plugin.Runtime, projectID string) ([]*tfe.TeamProjectAccess, error) {
	client := tfeConn(runtime).Client()
	return memoList(runtime, "teamProjectAccess/"+projectID, func() ([]*tfe.TeamProjectAccess, error) {
		return paginate(func(opts tfe.ListOptions) ([]*tfe.TeamProjectAccess, *tfe.Pagination, error) {
			res, err := client.TeamProjectAccess.List(context.Background(), tfe.TeamProjectAccessListOptions{
				ListOptions: opts,
				ProjectID:   projectID,
			})
			if err != nil {
				return nil, nil, err
			}
			return res.Items, res.Pagination, nil
		})
	})
}

func (r *mqlTfeProject) teamAccess() ([]any, error) {
	list, err := listProjectTeamAccess(r.MqlRuntime, r.Id.Data)
	if err != nil {
		return nil, err
	}
	out := make([]any, 0, len(list))
	for _, a := range list {
		res, err := newMqlTfeTeamProjectAccess(r.MqlRuntime, r.orgName, a)
		if err != nil {
			return nil, err
		}
		out = append(out, res)
	}
	return out, nil
}

func listWorkspaces(runtime *plugin.Runtime, org string) ([]*tfe.Workspace, error) {
	client := tfeConn(runtime).Client()
	return memoList(runtime, "workspaces/"+org, func() ([]*tfe.Workspace, error) {
		return paginate(func(opts tfe.ListOptions) ([]*tfe.Workspace, *tfe.Pagination, error) {
			// The current run and the effective tags are included so a
			// workspace's run status and tags cost no extra request.
			res, err := client.Workspaces.List(context.Background(), org, &tfe.WorkspaceListOptions{
				ListOptions: opts,
				Include:     []tfe.WSIncludeOpt{tfe.WSCurrentRun, tfe.WSEffectiveTagBindings},
			})
			if err != nil {
				return nil, nil, err
			}
			return res.Items, res.Pagination, nil
		})
	})
}

// vcsRepoDict maps a workspace's or policy set's VCS settings onto the keys of
// the Terraform provider's vcs_repo block, in camelCase. The OAuth token ID is
// left out: it is reachable as a typed reference.
func vcsRepoDict(v *tfe.VCSRepo) map[string]any {
	if v == nil {
		return nil
	}
	return map[string]any{
		"identifier":        v.Identifier,
		"displayIdentifier": v.DisplayIdentifier,
		"branch":            v.Branch,
		"ingressSubmodules": v.IngressSubmodules,
		"tagsRegex":         v.TagsRegex,
		"serviceProvider":   v.ServiceProvider,
		"repositoryHttpUrl": urlWithoutUserinfo(v.RepositoryHTTPURL),
	}
}

// effectiveTags maps a workspace's effective tag bindings, its own and the
// ones inherited from its project, to key and value. A tag without a value
// maps to the empty string. Null when the response carried no bindings
// relationship.
func effectiveTags(bindings []*tfe.EffectiveTagBinding) *llx.RawData {
	if bindings == nil {
		return llx.NilData
	}
	out := make(map[string]any, len(bindings))
	for _, b := range bindings {
		if b == nil || b.Key == "" {
			continue
		}
		out[b.Key] = b.Value
	}
	return llx.MapData(out, types.String)
}

func newMqlTfeWorkspace(runtime *plugin.Runtime, org string, w *tfe.Workspace) (*mqlTfeWorkspace, error) {
	if cached, ok := cachedResource[*mqlTfeWorkspace](runtime, "tfe.workspace", w.ID); ok {
		return cached, nil
	}
	res, err := CreateResource(runtime, "tfe.workspace", map[string]*llx.RawData{
		"__id":                        llx.StringData(w.ID),
		"id":                          llx.StringData(w.ID),
		"name":                        llx.StringData(w.Name),
		"description":                 llx.StringData(w.Description),
		"createdAt":                   llx.TimeDataPtr(timePtr(w.CreatedAt)),
		"updatedAt":                   llx.TimeDataPtr(timePtr(w.UpdatedAt)),
		"executionMode":               llx.StringData(w.ExecutionMode),
		"autoApply":                   llx.BoolData(w.AutoApply),
		"autoApplyRunTrigger":         llx.BoolData(w.AutoApplyRunTrigger),
		"terraformVersion":            llx.StringData(w.TerraformVersion),
		"workingDirectory":            llx.StringData(w.WorkingDirectory),
		"queueAllRuns":                llx.BoolData(w.QueueAllRuns),
		"speculativeEnabled":          llx.BoolData(w.SpeculativeEnabled),
		"fileTriggersEnabled":         llx.BoolData(w.FileTriggersEnabled),
		"triggerPrefixes":             llx.ArrayData(strSliceToAny(w.TriggerPrefixes), types.String),
		"triggerPatterns":             llx.ArrayData(strSliceToAny(w.TriggerPatterns), types.String),
		"assessmentsEnabled":          llx.BoolData(w.AssessmentsEnabled),
		"allowDestroyPlan":            llx.BoolData(w.AllowDestroyPlan),
		"globalRemoteState":           llx.BoolData(w.GlobalRemoteState),
		"locked":                      llx.BoolData(w.Locked),
		"resourceCount":               llx.IntData(w.ResourceCount),
		"tagNames":                    llx.ArrayData(strSliceToAny(w.TagNames), types.String),
		"tags":                        effectiveTags(w.EffectiveTagBindings),
		"vcsRepo":                     dictData(vcsRepoDict(w.VCSRepo)),
		"sourceName":                  llx.StringData(w.SourceName),
		"autoDestroyAt":               llx.TimeDataPtr(nullableAttr(w.AutoDestroyAt)),
		"autoDestroyActivityDuration": llx.StringDataPtr(nullableAttr(w.AutoDestroyActivityDuration)),
		"inheritsProjectAutoDestroy":  llx.BoolData(w.InheritsProjectAutoDestroy),
	})
	if err != nil {
		return nil, err
	}
	mqlW := res.(*mqlTfeWorkspace)
	mqlW.orgName = org
	mqlW.cacheRun = w.CurrentRun
	if w.Project != nil {
		mqlW.cacheProjectID = w.Project.ID
	}
	if w.SSHKey != nil {
		mqlW.cacheSSHKeyID = w.SSHKey.ID
	}
	if w.AgentPool != nil {
		mqlW.cacheAgentPoolID = w.AgentPool.ID
	}
	if w.VCSRepo != nil {
		mqlW.cacheOAuthTokenID = w.VCSRepo.OAuthTokenID
	}
	return mqlW, nil
}

type mqlTfeWorkspaceInternal struct {
	orgName           string
	cacheRun          *tfe.Run
	cacheProjectID    string
	cacheSSHKeyID     string
	cacheAgentPoolID  string
	cacheOAuthTokenID string
}

// workspaceByID resolves a workspace through the organization's workspace
// list, or returns nil when the workspace is not in it.
func workspaceByID(runtime *plugin.Runtime, org, id string) (*mqlTfeWorkspace, error) {
	if id == "" {
		return nil, nil
	}
	if cached, ok := cachedResource[*mqlTfeWorkspace](runtime, "tfe.workspace", id); ok {
		return cached, nil
	}
	index, err := memoIndex(runtime, "workspaces/"+org, func() ([]*tfe.Workspace, error) {
		return listWorkspaces(runtime, org)
	}, func(w *tfe.Workspace) string { return w.ID })
	if err != nil {
		return nil, err
	}
	w, ok := index[id]
	if !ok {
		return nil, nil
	}
	return newMqlTfeWorkspace(runtime, org, w)
}

func workspacesByIDs(runtime *plugin.Runtime, org string, ids []string) ([]any, error) {
	out := make([]any, 0, len(ids))
	for _, id := range ids {
		w, err := workspaceByID(runtime, org, id)
		if err != nil {
			return nil, err
		}
		if w != nil {
			out = append(out, w)
		}
	}
	return out, nil
}

func (r *mqlTfeWorkspace) project() (*mqlTfeProject, error) {
	p, err := projectByID(r.MqlRuntime, r.orgName, r.cacheProjectID)
	if err != nil {
		return nil, err
	}
	if p == nil {
		setNull(&r.Project)
	}
	return p, nil
}

func (r *mqlTfeWorkspace) sshKey() (*mqlTfeSshKey, error) {
	if r.cacheSSHKeyID == "" {
		setNull(&r.SshKey)
		return nil, nil
	}
	keys, err := listSSHKeys(r.MqlRuntime, r.orgName)
	if err != nil {
		return nil, err
	}
	for _, k := range keys {
		if k.ID == r.cacheSSHKeyID {
			return newMqlTfeSshKey(r.MqlRuntime, k)
		}
	}
	setNull(&r.SshKey)
	return nil, nil
}

func (r *mqlTfeWorkspace) vcsOauthClient() (*mqlTfeOauthClient, error) {
	if r.cacheOAuthTokenID == "" {
		setNull(&r.VcsOauthClient)
		return nil, nil
	}
	clients, err := listOAuthClients(r.MqlRuntime, r.orgName)
	if err != nil {
		return nil, err
	}
	if c := oauthClientForToken(clients, r.cacheOAuthTokenID); c != nil {
		return newMqlTfeOauthClient(r.MqlRuntime, c)
	}
	setNull(&r.VcsOauthClient)
	return nil, nil
}

// oauthClientForToken finds the VCS connection an OAuth token belongs to.
func oauthClientForToken(clients []*tfe.OAuthClient, tokenID string) *tfe.OAuthClient {
	for _, c := range clients {
		for _, t := range c.OAuthTokens {
			if t != nil && t.ID == tokenID {
				return c
			}
		}
	}
	return nil
}

func (r *mqlTfeWorkspace) currentRun() (*mqlTfeRun, error) {
	run := r.cacheRun
	if run == nil || run.ID == "" {
		setNull(&r.CurrentRun)
		return nil, nil
	}
	// A run the response did not include carries only its ID.
	if run.Status == "" {
		client := tfeConn(r.MqlRuntime).Client()
		full, err := client.Runs.Read(context.Background(), run.ID)
		if err != nil {
			return nil, classify(err)
		}
		run = full
	}
	res, err := CreateResource(r.MqlRuntime, "tfe.run", map[string]*llx.RawData{
		"__id":             llx.StringData(run.ID),
		"id":               llx.StringData(run.ID),
		"status":           llx.StringData(string(run.Status)),
		"source":           llx.StringData(string(run.Source)),
		"message":          llx.StringData(run.Message),
		"isDestroy":        llx.BoolData(run.IsDestroy),
		"planOnly":         llx.BoolData(run.PlanOnly),
		"autoApply":        llx.BoolData(run.AutoApply),
		"hasChanges":       llx.BoolData(run.HasChanges),
		"terraformVersion": llx.StringData(run.TerraformVersion),
		"createdAt":        llx.TimeDataPtr(timePtr(run.CreatedAt)),
	})
	if err != nil {
		return nil, err
	}
	return res.(*mqlTfeRun), nil
}

func newMqlTfeVariable(runtime *plugin.Runtime, id, key string, category tfe.CategoryType, hcl, sensitive bool, description string) (plugin.Resource, error) {
	// The variable's value is never passed on, sensitive or not.
	return CreateResource(runtime, "tfe.variable", map[string]*llx.RawData{
		"__id":        llx.StringData(id),
		"id":          llx.StringData(id),
		"key":         llx.StringData(key),
		"category":    llx.StringData(string(category)),
		"hcl":         llx.BoolData(hcl),
		"sensitive":   llx.BoolData(sensitive),
		"description": llx.StringData(description),
	})
}

func (r *mqlTfeWorkspace) variables() ([]any, error) {
	client := tfeConn(r.MqlRuntime).Client()
	vars, err := paginate(func(opts tfe.ListOptions) ([]*tfe.Variable, *tfe.Pagination, error) {
		res, err := client.Variables.List(context.Background(), r.Id.Data, &tfe.VariableListOptions{ListOptions: opts})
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

// variableSets lists the organization's variable sets that apply to the
// workspace: global sets, sets attached to the workspace, and sets attached to
// its project. The organization's list carries those attachments, so no
// per-workspace request is made.
func (r *mqlTfeWorkspace) variableSets() ([]any, error) {
	sets, err := listVariableSets(r.MqlRuntime, r.orgName)
	if err != nil {
		return nil, err
	}
	out := []any{}
	for _, s := range sets {
		if !variableSetAppliesTo(s, r.Id.Data, r.cacheProjectID) {
			continue
		}
		res, err := newMqlTfeVariableSet(r.MqlRuntime, r.orgName, s)
		if err != nil {
			return nil, err
		}
		out = append(out, res)
	}
	return out, nil
}

// variableSetAppliesTo reports whether a variable set applies to a workspace:
// globally, directly, or through the workspace's project.
func variableSetAppliesTo(s *tfe.VariableSet, workspaceID, projectID string) bool {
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

func (r *mqlTfeWorkspace) policySets() ([]any, error) {
	sets, err := listPolicySets(r.MqlRuntime, r.orgName)
	if err != nil {
		return nil, err
	}
	out := []any{}
	for _, s := range sets {
		if !policySetAppliesTo(s, r.Id.Data, r.cacheProjectID) {
			continue
		}
		res, err := newMqlTfePolicySet(r.MqlRuntime, r.orgName, s)
		if err != nil {
			return nil, err
		}
		out = append(out, res)
	}
	return out, nil
}

// listWorkspaceTeamAccess lists the team access entries of one workspace,
// once per connection, so a workspace's teamAccess and a team's
// workspaceAccess share the request.
func listWorkspaceTeamAccess(runtime *plugin.Runtime, workspaceID string) ([]*tfe.TeamAccess, error) {
	client := tfeConn(runtime).Client()
	return memoList(runtime, "teamAccess/"+workspaceID, func() ([]*tfe.TeamAccess, error) {
		return paginate(func(opts tfe.ListOptions) ([]*tfe.TeamAccess, *tfe.Pagination, error) {
			res, err := client.TeamAccess.List(context.Background(), &tfe.TeamAccessListOptions{
				ListOptions: opts,
				WorkspaceID: workspaceID,
			})
			if err != nil {
				return nil, nil, err
			}
			return res.Items, res.Pagination, nil
		})
	})
}

func (r *mqlTfeWorkspace) teamAccess() ([]any, error) {
	list, err := listWorkspaceTeamAccess(r.MqlRuntime, r.Id.Data)
	if err != nil {
		return nil, err
	}
	out := make([]any, 0, len(list))
	for _, a := range list {
		res, err := newMqlTfeTeamAccess(r.MqlRuntime, r.orgName, a)
		if err != nil {
			return nil, err
		}
		out = append(out, res)
	}
	return out, nil
}

// remoteStateConsumers lists the workspaces the API names as allowed to read
// this workspace's state. Each is resolved through the organization's
// workspace list, so it is the same resource wherever it is reached from.
func (r *mqlTfeWorkspace) remoteStateConsumers() ([]any, error) {
	client := tfeConn(r.MqlRuntime).Client()
	consumers, err := paginate(func(opts tfe.ListOptions) ([]*tfe.Workspace, *tfe.Pagination, error) {
		res, err := client.Workspaces.ListRemoteStateConsumers(context.Background(), r.Id.Data, &tfe.RemoteStateConsumersListOptions{ListOptions: opts})
		if err != nil {
			return nil, nil, err
		}
		return res.Items, res.Pagination, nil
	})
	if err != nil {
		return nil, err
	}
	ids := make([]string, 0, len(consumers))
	for _, w := range consumers {
		if w != nil {
			ids = append(ids, w.ID)
		}
	}
	return workspacesByIDs(r.MqlRuntime, r.orgName, ids)
}
