// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"context"
	"errors"
	"fmt"

	"github.com/hashicorp/go-tfe"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
)

func listTeams(runtime *plugin.Runtime, org string) ([]*tfe.Team, error) {
	client := tfeConn(runtime).Client()
	return memoList(runtime, "teams/"+org, func() ([]*tfe.Team, error) {
		return paginate(func(opts tfe.ListOptions) ([]*tfe.Team, *tfe.Pagination, error) {
			res, err := client.Teams.List(context.Background(), org, &tfe.TeamListOptions{
				ListOptions: opts,
				Include:     []tfe.TeamIncludeOpt{tfe.TeamUsers},
			})
			if err != nil {
				return nil, nil, err
			}
			return res.Items, res.Pagination, nil
		})
	})
}

// organizationAccessDict maps a team's organization permissions onto the keys
// of the Terraform provider's organization_access block, in camelCase.
func organizationAccessDict(a *tfe.OrganizationAccess) map[string]any {
	if a == nil {
		return nil
	}
	return map[string]any{
		"managePolicies":           a.ManagePolicies,
		"managePolicyOverrides":    a.ManagePolicyOverrides,
		"delegatePolicyOverrides":  a.DelegatePolicyOverrides,
		"manageWorkspaces":         a.ManageWorkspaces,
		"manageVcsSettings":        a.ManageVCSSettings,
		"manageProviders":          a.ManageProviders,
		"manageModules":            a.ManageModules,
		"manageRunTasks":           a.ManageRunTasks,
		"manageProjects":           a.ManageProjects,
		"readWorkspaces":           a.ReadWorkspaces,
		"readProjects":             a.ReadProjects,
		"manageMembership":         a.ManageMembership,
		"manageTeams":              a.ManageTeams,
		"manageOrganizationAccess": a.ManageOrganizationAccess,
		"accessSecretTeams":        a.AccessSecretTeams,
		"manageAgentPools":         a.ManageAgentPools,
	}
}

func newMqlTfeTeam(runtime *plugin.Runtime, org string, t *tfe.Team) (*mqlTfeTeam, error) {
	if cached, ok := cachedResource[*mqlTfeTeam](runtime, "tfe.team", t.ID); ok {
		return cached, nil
	}
	res, err := CreateResource(runtime, "tfe.team", map[string]*llx.RawData{
		"__id":                       llx.StringData(t.ID),
		"id":                         llx.StringData(t.ID),
		"name":                       llx.StringData(t.Name),
		"visibility":                 llx.StringData(t.Visibility),
		"ssoTeamId":                  llx.StringData(t.SSOTeamID),
		"allowMemberTokenManagement": llx.BoolData(t.AllowMemberTokenManagement),
		"memberCount":                llx.IntData(t.UserCount),
		"organizationAccess":         dictData(organizationAccessDict(t.OrganizationAccess)),
	})
	if err != nil {
		return nil, err
	}
	mqlTeam := res.(*mqlTfeTeam)
	mqlTeam.orgName = org
	mqlTeam.cacheUsers = t.Users
	return mqlTeam, nil
}

type mqlTfeTeamInternal struct {
	orgName    string
	cacheUsers []*tfe.User
}

func (r *mqlTfeTeam) members() ([]any, error) {
	out := make([]any, 0, len(r.cacheUsers))
	for _, u := range r.cacheUsers {
		if u == nil || u.ID == "" {
			continue
		}
		res, err := newMqlTfeUser(r.MqlRuntime, u)
		if err != nil {
			return nil, err
		}
		out = append(out, res)
	}
	return out, nil
}

func (r *mqlTfeTeam) tokens() ([]any, error) {
	tokens, err := listTeamTokens(r.MqlRuntime, r.orgName)
	if err != nil {
		return nil, err
	}
	out := []any{}
	for _, t := range tokens {
		if t.Team == nil || t.Team.ID != r.Id.Data {
			continue
		}
		res, err := newMqlTfeTeamToken(r.MqlRuntime, r.orgName, t)
		if err != nil {
			return nil, err
		}
		out = append(out, res)
	}
	return out, nil
}

// teamByID resolves a team through the organization's team list. It returns
// nil when the team is not in the list, which happens for a secret team the
// token may not see.
func teamByID(runtime *plugin.Runtime, org, id string) (*mqlTfeTeam, error) {
	if id == "" {
		return nil, nil
	}
	if cached, ok := cachedResource[*mqlTfeTeam](runtime, "tfe.team", id); ok {
		return cached, nil
	}
	index, err := memoIndex(runtime, "teams/"+org, func() ([]*tfe.Team, error) {
		return listTeams(runtime, org)
	}, func(t *tfe.Team) string { return t.ID })
	if err != nil {
		return nil, err
	}
	t, ok := index[id]
	if !ok {
		return nil, nil
	}
	return newMqlTfeTeam(runtime, org, t)
}

// workspaceAccess lists the team's access to the organization's workspaces.
// The API lists access per workspace only, so this reads every workspace's
// list, a few at a time, and keeps the entries of this team. A workspace's own
// teamAccess reuses those lists.
func (r *mqlTfeTeam) workspaceAccess() ([]any, error) {
	workspaces, err := listWorkspaces(r.MqlRuntime, r.orgName)
	if err != nil {
		return nil, err
	}
	ids := make([]string, 0, len(workspaces))
	for _, w := range workspaces {
		if w != nil && w.ID != "" {
			ids = append(ids, w.ID)
		}
	}
	lists, err := fanOut(ids, fanOutLimit, func(id string) ([]*tfe.TeamAccess, error) {
		return listWorkspaceTeamAccess(r.MqlRuntime, id)
	})
	if err != nil {
		return nil, err
	}
	out := []any{}
	for _, list := range lists {
		for _, a := range list {
			if a == nil || a.Team == nil || a.Team.ID != r.Id.Data {
				continue
			}
			res, err := newMqlTfeTeamAccess(r.MqlRuntime, r.orgName, a)
			if err != nil {
				return nil, err
			}
			out = append(out, res)
		}
	}
	return out, nil
}

// projectAccess lists the team's access to the organization's projects, read
// the same way as workspaceAccess from every project's list.
func (r *mqlTfeTeam) projectAccess() ([]any, error) {
	projects, err := listProjects(r.MqlRuntime, r.orgName)
	if err != nil {
		return nil, err
	}
	ids := make([]string, 0, len(projects))
	for _, p := range projects {
		if p != nil && p.ID != "" {
			ids = append(ids, p.ID)
		}
	}
	lists, err := fanOut(ids, fanOutLimit, func(id string) ([]*tfe.TeamProjectAccess, error) {
		return listProjectTeamAccess(r.MqlRuntime, id)
	})
	if err != nil {
		return nil, err
	}
	out := []any{}
	for _, list := range lists {
		for _, a := range list {
			if a == nil || a.Team == nil || a.Team.ID != r.Id.Data {
				continue
			}
			res, err := newMqlTfeTeamProjectAccess(r.MqlRuntime, r.orgName, a)
			if err != nil {
				return nil, err
			}
			out = append(out, res)
		}
	}
	return out, nil
}

func teamsByIDs(runtime *plugin.Runtime, org string, ids []string) ([]any, error) {
	out := make([]any, 0, len(ids))
	for _, id := range ids {
		t, err := teamByID(runtime, org, id)
		if err != nil {
			return nil, err
		}
		if t != nil {
			out = append(out, t)
		}
	}
	return out, nil
}

func newMqlTfeTeamAccess(runtime *plugin.Runtime, org string, a *tfe.TeamAccess) (*mqlTfeTeamAccess, error) {
	if cached, ok := cachedResource[*mqlTfeTeamAccess](runtime, "tfe.teamAccess", a.ID); ok {
		return cached, nil
	}
	res, err := CreateResource(runtime, "tfe.teamAccess", map[string]*llx.RawData{
		"__id":   llx.StringData(a.ID),
		"id":     llx.StringData(a.ID),
		"access": llx.StringData(string(a.Access)),
		"permissions": llx.DictData(map[string]any{
			"runs":             string(a.Runs),
			"variables":        string(a.Variables),
			"stateVersions":    string(a.StateVersions),
			"sentinelMocks":    string(a.SentinelMocks),
			"workspaceLocking": a.WorkspaceLocking,
			"runTasks":         a.RunTasks,
			"policyOverrides":  a.PolicyOverrides,
		}),
		"canApply": llx.BoolData(teamAccessCanApply(string(a.Access), string(a.Runs))),
	})
	if err != nil {
		return nil, err
	}
	mqlA := res.(*mqlTfeTeamAccess)
	mqlA.orgName = org
	if a.Team != nil {
		mqlA.cacheTeamID = a.Team.ID
	}
	if a.Workspace != nil {
		mqlA.cacheWorkspaceID = a.Workspace.ID
	}
	return mqlA, nil
}

type mqlTfeTeamAccessInternal struct {
	orgName          string
	cacheTeamID      string
	cacheWorkspaceID string
}

func (r *mqlTfeTeamAccess) team() (*mqlTfeTeam, error) {
	t, err := teamByID(r.MqlRuntime, r.orgName, r.cacheTeamID)
	if err != nil {
		return nil, err
	}
	if t == nil {
		setNull(&r.Team)
	}
	return t, nil
}

func (r *mqlTfeTeamAccess) workspace() (*mqlTfeWorkspace, error) {
	w, err := workspaceByID(r.MqlRuntime, r.orgName, r.cacheWorkspaceID)
	if err != nil {
		return nil, err
	}
	if w == nil {
		setNull(&r.Workspace)
	}
	return w, nil
}

// teamAccessCanApply reports whether a workspace access level lets the team
// confirm and apply plans: the write and admin levels do, and a custom level
// does when its runs permission is apply.
func teamAccessCanApply(access, runs string) bool {
	switch access {
	case "write", "admin":
		return true
	case "custom":
		return runs == "apply"
	}
	return false
}

// teamProjectAccessCanApply reports the same for a project access level, whose
// write, maintain and admin levels apply in the project's workspaces.
func teamProjectAccessCanApply(access, workspaceRuns string) bool {
	switch access {
	case "write", "maintain", "admin":
		return true
	case "custom":
		return workspaceRuns == "apply"
	}
	return false
}

func newMqlTfeTeamProjectAccess(runtime *plugin.Runtime, org string, a *tfe.TeamProjectAccess) (*mqlTfeTeamProjectAccess, error) {
	var projectAccess, workspaceAccess map[string]any
	workspaceRuns := ""
	if p := a.ProjectAccess; p != nil {
		projectAccess = map[string]any{
			"settings":     string(p.ProjectSettingsPermission),
			"teams":        string(p.ProjectTeamsPermission),
			"variableSets": string(p.ProjectVariableSetsPermission),
		}
	}
	if w := a.WorkspaceAccess; w != nil {
		workspaceRuns = string(w.WorkspaceRunsPermission)
		workspaceAccess = map[string]any{
			"runs":            string(w.WorkspaceRunsPermission),
			"sentinelMocks":   string(w.WorkspaceSentinelMocksPermission),
			"stateVersions":   string(w.WorkspaceStateVersionsPermission),
			"variables":       string(w.WorkspaceVariablesPermission),
			"create":          w.WorkspaceCreatePermission,
			"locking":         w.WorkspaceLockingPermission,
			"move":            w.WorkspaceMovePermission,
			"delete":          w.WorkspaceDeletePermission,
			"runTasks":        w.WorkspaceRunTasksPermission,
			"policyOverrides": w.WorkspacePolicyOverridesPermission,
		}
	}
	if cached, ok := cachedResource[*mqlTfeTeamProjectAccess](runtime, "tfe.teamProjectAccess", a.ID); ok {
		return cached, nil
	}
	res, err := CreateResource(runtime, "tfe.teamProjectAccess", map[string]*llx.RawData{
		"__id":            llx.StringData(a.ID),
		"id":              llx.StringData(a.ID),
		"access":          llx.StringData(string(a.Access)),
		"projectAccess":   dictData(projectAccess),
		"workspaceAccess": dictData(workspaceAccess),
		"canApply":        llx.BoolData(teamProjectAccessCanApply(string(a.Access), workspaceRuns)),
	})
	if err != nil {
		return nil, err
	}
	mqlA := res.(*mqlTfeTeamProjectAccess)
	mqlA.orgName = org
	if a.Team != nil {
		mqlA.cacheTeamID = a.Team.ID
	}
	if a.Project != nil {
		mqlA.cacheProjectID = a.Project.ID
	}
	return mqlA, nil
}

type mqlTfeTeamProjectAccessInternal struct {
	orgName        string
	cacheTeamID    string
	cacheProjectID string
}

func (r *mqlTfeTeamProjectAccess) team() (*mqlTfeTeam, error) {
	t, err := teamByID(r.MqlRuntime, r.orgName, r.cacheTeamID)
	if err != nil {
		return nil, err
	}
	if t == nil {
		setNull(&r.Team)
	}
	return t, nil
}

func (r *mqlTfeTeamProjectAccess) project() (*mqlTfeProject, error) {
	p, err := projectByID(r.MqlRuntime, r.orgName, r.cacheProjectID)
	if err != nil {
		return nil, err
	}
	if p == nil {
		setNull(&r.Project)
	}
	return p, nil
}

func listTeamTokens(runtime *plugin.Runtime, org string) ([]*tfe.TeamToken, error) {
	client := tfeConn(runtime).Client()
	return memoList(runtime, "teamTokens/"+org, func() ([]*tfe.TeamToken, error) {
		return paginate(func(opts tfe.ListOptions) ([]*tfe.TeamToken, *tfe.Pagination, error) {
			res, err := client.TeamTokens.List(context.Background(), org, &tfe.TeamTokenListOptions{ListOptions: opts})
			if err != nil {
				return nil, nil, err
			}
			return res.Items, res.Pagination, nil
		})
	})
}

func newMqlTfeTeamToken(runtime *plugin.Runtime, org string, t *tfe.TeamToken) (*mqlTfeTeamToken, error) {
	description := ""
	if t.Description != nil {
		description = *t.Description
	}
	if cached, ok := cachedResource[*mqlTfeTeamToken](runtime, "tfe.teamToken", t.ID); ok {
		return cached, nil
	}
	res, err := CreateResource(runtime, "tfe.teamToken", map[string]*llx.RawData{
		"__id":        llx.StringData(t.ID),
		"id":          llx.StringData(t.ID),
		"description": llx.StringData(description),
		"createdAt":   llx.TimeDataPtr(timePtr(t.CreatedAt)),
		"lastUsedAt":  llx.TimeDataPtr(timePtr(t.LastUsedAt)),
		"expiresAt":   llx.TimeDataPtr(timePtr(t.ExpiredAt)),
	})
	if err != nil {
		return nil, err
	}
	mqlT := res.(*mqlTfeTeamToken)
	mqlT.orgName = org
	if t.Team != nil {
		mqlT.cacheTeamID = t.Team.ID
	}
	return mqlT, nil
}

type mqlTfeTeamTokenInternal struct {
	orgName     string
	cacheTeamID string
}

func (r *mqlTfeTeamToken) team() (*mqlTfeTeam, error) {
	t, err := teamByID(r.MqlRuntime, r.orgName, r.cacheTeamID)
	if err != nil {
		return nil, err
	}
	if t == nil {
		setNull(&r.Team)
	}
	return t, nil
}

func (r *mqlTfeOrganization) teamTokens() ([]any, error) {
	tokens, err := listTeamTokens(r.MqlRuntime, r.Name.Data)
	if err != nil {
		return nil, err
	}
	out := make([]any, 0, len(tokens))
	for _, t := range tokens {
		res, err := newMqlTfeTeamToken(r.MqlRuntime, r.Name.Data, t)
		if err != nil {
			return nil, err
		}
		out = append(out, res)
	}
	return out, nil
}

// token reads the organization API token. The API answers 404 both when the
// organization has no token and when the caller may not read it. Only a caller
// whose organization permissions allow managing the API token can tell the two
// apart, so only for that caller does a 404 read as "no token".
func (r *mqlTfeOrganization) token() (*mqlTfeOrganizationToken, error) {
	client := tfeConn(r.MqlRuntime).Client()
	t, err := client.OrganizationTokens.Read(context.Background(), r.Name.Data)
	if errors.Is(err, tfe.ErrResourceNotFound) {
		if r.canManageAPIToken {
			setNull(&r.Token)
			return nil, nil
		}
		// The caller lacks the permission that would let a 404 mean "no
		// token", so the answer is a refusal rather than an absence.
		return nil, llx.Forbidden(
			fmt.Errorf("cannot tell whether organization %q has an API token: the API token may not manage organization tokens: %w", r.Name.Data, err),
			llx.WithPermissions("can-update-api-token"),
		)
	}
	if err != nil {
		return nil, classify(err)
	}
	res, err := CreateResource(r.MqlRuntime, "tfe.organizationToken", map[string]*llx.RawData{
		"__id":        llx.StringData(t.ID),
		"id":          llx.StringData(t.ID),
		"description": llx.StringData(t.Description),
		"createdAt":   llx.TimeDataPtr(timePtr(t.CreatedAt)),
		"lastUsedAt":  llx.TimeDataPtr(timePtr(t.LastUsedAt)),
		"expiresAt":   llx.TimeDataPtr(timePtr(t.ExpiredAt)),
	})
	if err != nil {
		return nil, err
	}
	return res.(*mqlTfeOrganizationToken), nil
}
