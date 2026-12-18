// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"context"
	"slices"
	"sort"

	"github.com/rs/zerolog/log"

	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/env0/connection"
	"go.mondoo.com/mql/types"
)

func contextBG() context.Context {
	return context.Background()
}

// --- credentials ----------------------------------------------------------

// credentialRecord holds the metadata of a credential. The API returns
// `value` as null on this endpoint; the struct has no field for it anyway.
type credentialRecord struct {
	ID            string     `json:"id"`
	Name          string     `json:"name"`
	Type          string     `json:"type"`
	ProjectID     string     `json:"projectId"`
	ProjectIDs    []string   `json:"projectIds"`
	AwsAccountID  string     `json:"awsAccountId"`
	UpdatedAt     string     `json:"updatedAt"`
	CreatedByUser userRecord `json:"createdByUser"`
}

func fetchCredentials(runtime *plugin.Runtime) ([]credentialRecord, error) {
	return cachedList(runtime, "credentials", loadCredentials)
}

func loadCredentials(runtime *plugin.Runtime) ([]credentialRecord, error) {
	q, err := orgQuery(runtime)
	if err != nil {
		return nil, err
	}
	var recs []credentialRecord
	if err := get(runtime, "/credentials", q, &recs); err != nil {
		return nil, err
	}
	return recs, nil
}

type mqlEnv0CredentialInternal struct {
	cacheProjectID   string
	cacheProjectIDs  []string
	cacheCreatedByID string
}

func newEnv0Credential(runtime *plugin.Runtime, rec *credentialRecord) (*mqlEnv0Credential, error) {
	res, err := CreateResource(runtime, "env0.credential", map[string]*llx.RawData{
		"__id":         llx.StringData(rec.ID),
		"id":           llx.StringData(rec.ID),
		"name":         llx.StringData(rec.Name),
		"type":         llx.StringData(rec.Type),
		"awsAccountId": llx.StringDataPtr(strPtr(rec.AwsAccountID)),
		"updatedAt":    llx.TimeDataPtr(parseTime(rec.UpdatedAt)),
	})
	if err != nil {
		return nil, err
	}
	c := res.(*mqlEnv0Credential)
	c.cacheProjectID = rec.ProjectID
	c.cacheProjectIDs = rec.ProjectIDs
	c.cacheCreatedByID = rec.CreatedByUser.UserID
	return c, nil
}

func credentialByID(runtime *plugin.Runtime, id string) (*mqlEnv0Credential, error) {
	if id == "" {
		return nil, nil
	}
	idx, err := indexByID(runtime, "credentials", fetchCredentials, func(r *credentialRecord) string { return r.ID })
	if err != nil {
		return nil, err
	}
	if rec, ok := idx[id]; ok {
		return newEnv0Credential(runtime, rec)
	}
	return nil, nil
}

func (r *mqlEnv0Organization) credentials() ([]any, error) {
	recs, err := fetchCredentials(r.MqlRuntime)
	if err != nil {
		return nil, err
	}
	res := make([]any, 0, len(recs))
	for i := range recs {
		c, err := newEnv0Credential(r.MqlRuntime, &recs[i])
		if err != nil {
			return nil, err
		}
		res = append(res, c)
	}
	return res, nil
}

func (r *mqlEnv0Credential) id() (string, error) {
	return r.Id.Data, nil
}

func (r *mqlEnv0Credential) ownerProject() (*mqlEnv0Project, error) {
	p, err := projectByID(r.MqlRuntime, r.cacheProjectID)
	if err != nil {
		return nil, err
	}
	if p == nil {
		r.OwnerProject.State = plugin.StateIsSet | plugin.StateIsNull
	}
	return p, nil
}

func (r *mqlEnv0Credential) projects() ([]any, error) {
	return projectsByID(r.MqlRuntime, r.cacheProjectIDs)
}

func (r *mqlEnv0Credential) createdBy() (*mqlEnv0User, error) {
	u, err := userByID(r.MqlRuntime, r.cacheCreatedByID)
	if err != nil {
		return nil, err
	}
	if u == nil {
		r.CreatedBy.State = plugin.StateIsSet | plugin.StateIsNull
	}
	return u, nil
}

// --- API keys -------------------------------------------------------------

// apiKeyRecord holds the metadata of an API key. The struct has no field for
// `apiKeySecret`, so the secret is never held even if the API returned it.
type apiKeyRecord struct {
	ID                 string            `json:"id"`
	Name               string            `json:"name"`
	APIKeyID           string            `json:"apiKeyId"`
	OrganizationRole   string            `json:"organizationRole"`
	ReadOnly           bool              `json:"readOnly"`
	IsBlocked          bool              `json:"isBlocked"`
	ExceedsMaxLifetime bool              `json:"exceedsMaxLifetime"`
	IPAllowlist        []ipAllowlistRule `json:"ipAllowlist"`
	CreatedBy          string            `json:"createdBy"`
	CreatedAt          string            `json:"createdAt"`
	LastUsedAt         string            `json:"lastUsedAt"`
	ExpiresAt          string            `json:"expiresAt"`
}

type mqlEnv0ApiKeyInternal struct {
	cacheCreatedByID string
}

func (r *mqlEnv0Organization) apiKeys() ([]any, error) {
	q, err := orgQuery(r.MqlRuntime)
	if err != nil {
		return nil, err
	}
	var recs []apiKeyRecord
	if err := get(r.MqlRuntime, "/api-keys", q, &recs); err != nil {
		return nil, err
	}
	res := make([]any, 0, len(recs))
	for i := range recs {
		rec := &recs[i]
		allowlist, err := dictSlice(rec.IPAllowlist)
		if err != nil {
			return nil, err
		}
		k, err := CreateResource(r.MqlRuntime, "env0.apiKey", map[string]*llx.RawData{
			"__id":               llx.StringData(rec.ID),
			"id":                 llx.StringData(rec.ID),
			"name":               llx.StringData(rec.Name),
			"keyId":              llx.StringData(rec.APIKeyID),
			"organizationRole":   llx.StringData(rec.OrganizationRole),
			"readOnly":           llx.BoolData(rec.ReadOnly),
			"blocked":            llx.BoolData(rec.IsBlocked),
			"exceedsMaxLifetime": llx.BoolData(rec.ExceedsMaxLifetime),
			"ipAllowlist":        llx.ArrayData(allowlist, types.Dict),
			"createdAt":          llx.TimeDataPtr(parseTime(rec.CreatedAt)),
			"lastUsedAt":         llx.TimeDataPtr(parseTime(rec.LastUsedAt)),
			"expiresAt":          llx.TimeDataPtr(parseTime(rec.ExpiresAt)),
		})
		if err != nil {
			return nil, err
		}
		key := k.(*mqlEnv0ApiKey)
		key.cacheCreatedByID = rec.CreatedBy
		res = append(res, key)
	}
	return res, nil
}

func (r *mqlEnv0ApiKey) id() (string, error) {
	return r.Id.Data, nil
}

func (r *mqlEnv0ApiKey) customRole() (*mqlEnv0CustomRole, error) {
	role, err := customRoleByID(r.MqlRuntime, r.OrganizationRole.Data)
	if err != nil {
		return nil, err
	}
	if role == nil {
		r.CustomRole.State = plugin.StateIsSet | plugin.StateIsNull
	}
	return role, nil
}

func (r *mqlEnv0ApiKey) createdBy() (*mqlEnv0User, error) {
	u, err := userByID(r.MqlRuntime, r.cacheCreatedByID)
	if err != nil {
		return nil, err
	}
	if u == nil {
		r.CreatedBy.State = plugin.StateIsSet | plugin.StateIsNull
	}
	return u, nil
}

// --- agents ---------------------------------------------------------------

type agentRecord struct {
	ID          string            `json:"id"`
	Name        string            `json:"name"`
	Description string            `json:"description"`
	AgentKey    string            `json:"agentKey"`
	Status      string            `json:"status"`
	Version     string            `json:"version"`
	IsSaas      bool              `json:"isSaas"`
	IsDefault   bool              `json:"isDefault"`
	IPAllowlist []ipAllowlistRule `json:"ipAllowlist"`
	CreatedBy   string            `json:"createdBy"`
	CreatedAt   string            `json:"createdAt"`
	UpdatedAt   string            `json:"updatedAt"`
}

func fetchAgents(runtime *plugin.Runtime) ([]agentRecord, error) {
	return cachedList(runtime, "agents", loadAgents)
}

func loadAgents(runtime *plugin.Runtime) ([]agentRecord, error) {
	q, err := orgQuery(runtime)
	if err != nil {
		return nil, err
	}
	var recs []agentRecord
	if err := get(runtime, "/agents", q, &recs); err != nil {
		return nil, err
	}
	return recs, nil
}

// agentAssignmentsRecord maps projects to the agent that runs them. A project
// missing from the map runs on the default agent. env0 names an agent by its
// ID or, in older records, by its agent key; agentByRef accepts either.
type agentAssignmentsRecord struct {
	DefaultAgent   string         `json:"defaultAgent"`
	ProjectsAgents map[string]any `json:"projectsAgents"`
}

// agentFor returns the agent reference (ID or key) that runs a project. A
// value that is not a string is ignored, so one odd entry cannot fail the
// decode of the whole map.
func (a *agentAssignmentsRecord) agentFor(projectID string) string {
	if v, ok := a.ProjectsAgents[projectID]; ok {
		if ref, isStr := v.(string); isStr && ref != "" {
			return ref
		} else if !isStr && v != nil {
			log.Debug().Str("project", projectID).Interface("value", v).Msg("env0> ignoring non-string agent assignment")
		}
	}
	return a.DefaultAgent
}

func fetchAgentAssignments(runtime *plugin.Runtime) (*agentAssignmentsRecord, error) {
	v, err := env0Conn(runtime).Memo("agentAssignments", func() (any, error) {
		q, err := orgQuery(runtime)
		if err != nil {
			return nil, err
		}
		var rec agentAssignmentsRecord
		if err := get(runtime, "/agents/projects-assignments", q, &rec); err != nil {
			return nil, err
		}
		return &rec, nil
	})
	if err != nil {
		return nil, err
	}
	return v.(*agentAssignmentsRecord), nil
}

type mqlEnv0AgentInternal struct {
	cacheCreatedByID string
}

func newEnv0Agent(runtime *plugin.Runtime, rec *agentRecord) (*mqlEnv0Agent, error) {
	allowlist, err := dictSlice(rec.IPAllowlist)
	if err != nil {
		return nil, err
	}
	id := rec.ID
	if id == "" {
		id = rec.AgentKey
	}
	res, err := CreateResource(runtime, "env0.agent", map[string]*llx.RawData{
		"__id":        llx.StringData(id),
		"id":          llx.StringData(rec.ID),
		"name":        llx.StringData(rec.Name),
		"description": llx.StringData(rec.Description),
		"agentKey":    llx.StringData(rec.AgentKey),
		"status":      llx.StringDataPtr(strPtr(rec.Status)),
		"version":     llx.StringDataPtr(strPtr(rec.Version)),
		"saas":        llx.BoolData(rec.IsSaas),
		"isDefault":   llx.BoolData(rec.IsDefault),
		"ipAllowlist": llx.ArrayData(allowlist, types.Dict),
		"createdAt":   llx.TimeDataPtr(parseTime(rec.CreatedAt)),
		"updatedAt":   llx.TimeDataPtr(parseTime(rec.UpdatedAt)),
	})
	if err != nil {
		return nil, err
	}
	a := res.(*mqlEnv0Agent)
	a.cacheCreatedByID = rec.CreatedBy
	return a, nil
}

// agentByRef resolves an agent by its ID or its agent key.
func agentByRef(runtime *plugin.Runtime, ref string) (*mqlEnv0Agent, error) {
	if ref == "" {
		return nil, nil
	}
	byID, err := indexByID(runtime, "agentsByID", fetchAgents, func(r *agentRecord) string { return r.ID })
	if err != nil {
		return nil, err
	}
	if rec, ok := byID[ref]; ok {
		return newEnv0Agent(runtime, rec)
	}
	byKey, err := indexByID(runtime, "agentsByKey", fetchAgents, func(r *agentRecord) string { return r.AgentKey })
	if err != nil {
		return nil, err
	}
	if rec, ok := byKey[ref]; ok {
		return newEnv0Agent(runtime, rec)
	}
	return nil, nil
}

func (r *mqlEnv0Organization) agents() ([]any, error) {
	recs, err := fetchAgents(r.MqlRuntime)
	if err != nil {
		return nil, err
	}
	res := make([]any, 0, len(recs))
	for i := range recs {
		a, err := newEnv0Agent(r.MqlRuntime, &recs[i])
		if err != nil {
			return nil, err
		}
		res = append(res, a)
	}
	return res, nil
}

func (r *mqlEnv0Organization) defaultAgent() (*mqlEnv0Agent, error) {
	assignments, err := fetchAgentAssignments(r.MqlRuntime)
	if err != nil {
		return nil, err
	}
	a, err := agentByRef(r.MqlRuntime, assignments.DefaultAgent)
	if err != nil {
		return nil, err
	}
	if a == nil {
		r.DefaultAgent.State = plugin.StateIsSet | plugin.StateIsNull
	}
	return a, nil
}

func (r *mqlEnv0Agent) id() (string, error) {
	return r.Id.Data, nil
}

// projects lists the projects whose deployments run on the agent: those
// assigned to it, and for the default agent those with no assignment.
func (r *mqlEnv0Agent) projects() ([]any, error) {
	assignments, err := fetchAgentAssignments(r.MqlRuntime)
	if err != nil {
		return nil, err
	}
	projects, err := fetchProjects(r.MqlRuntime)
	if err != nil {
		return nil, err
	}
	res := []any{}
	for i := range projects {
		ref := assignments.agentFor(projects[i].ID)
		if ref == "" || (ref != r.Id.Data && ref != r.AgentKey.Data) {
			continue
		}
		p, err := newEnv0Project(r.MqlRuntime, &projects[i])
		if err != nil {
			return nil, err
		}
		res = append(res, p)
	}
	return res, nil
}

func (r *mqlEnv0Agent) createdBy() (*mqlEnv0User, error) {
	u, err := userByID(r.MqlRuntime, r.cacheCreatedByID)
	if err != nil {
		return nil, err
	}
	if u == nil {
		r.CreatedBy.State = plugin.StateIsSet | plugin.StateIsNull
	}
	return u, nil
}

// --- approval policies ----------------------------------------------------

// repoTemplateRecord is the repository part shared by approval policies and
// custom flows, which env0 stores as templates.
type repoTemplateRecord struct {
	ID                   string      `json:"id"`
	Name                 string      `json:"name"`
	Repository           string      `json:"repository"`
	Revision             string      `json:"revision"`
	Path                 string      `json:"path"`
	IsGitLab             bool        `json:"isGitLab"`
	IsGitLabEnterprise   bool        `json:"isGitLabEnterprise"`
	IsGitHubEnterprise   bool        `json:"isGitHubEnterprise"`
	IsBitbucketServer    bool        `json:"isBitbucketServer"`
	IsAzureDevOps        bool        `json:"isAzureDevOps"`
	GithubInstallationID *float64    `json:"githubInstallationId"`
	BitbucketClientKey   present     `json:"bitbucketClientKey"`
	VcsConnectionID      *string     `json:"vcsConnectionId"`
	SshKeys              []sshKeyRef `json:"sshKeys"`
}

func (t *repoTemplateRecord) vcsFlags() vcsFlags {
	return vcsFlags{
		repository:           t.Repository,
		gitlab:               t.IsGitLab,
		gitlabEnterprise:     t.IsGitLabEnterprise,
		githubEnterprise:     t.IsGitHubEnterprise,
		bitbucketServer:      t.IsBitbucketServer,
		azureDevops:          t.IsAzureDevOps,
		githubInstallationID: t.GithubInstallationID,
		bitbucketClientKey:   t.BitbucketClientKey,
	}
}

// vcsFlags are the per-provider markers env0 sets on a template-like record.
type vcsFlags struct {
	repository           string
	gitlab               bool
	gitlabEnterprise     bool
	githubEnterprise     bool
	bitbucketServer      bool
	azureDevops          bool
	githubInstallationID *float64
	bitbucketClientKey   present
}

// provider names the git provider of the repository from env0's markers.
// A repository read through a VCS connection or a plain git token carries
// none of them and is null.
func (f vcsFlags) provider() *string {
	var p string
	switch {
	case f.repository == "":
		return nil
	case f.azureDevops:
		p = "azureDevops"
	case f.bitbucketServer:
		p = "bitbucketServer"
	case f.gitlabEnterprise:
		p = "gitlabEnterprise"
	case f.gitlab:
		p = "gitlab"
	case f.githubEnterprise:
		p = "githubEnterprise"
	case f.githubInstallationID != nil:
		p = "github"
	case bool(f.bitbucketClientKey):
		p = "bitbucket"
	default:
		return nil
	}
	return &p
}

func (t *repoTemplateRecord) args() map[string]*llx.RawData {
	return map[string]*llx.RawData{
		"__id":        llx.StringData(t.ID),
		"id":          llx.StringData(t.ID),
		"name":        llx.StringData(t.Name),
		"repository":  llx.StringData(t.Repository),
		"revision":    llx.StringDataPtr(strPtr(t.Revision)),
		"path":        llx.StringDataPtr(strPtr(t.Path)),
		"vcsProvider": llx.StringDataPtr(t.vcsFlags().provider()),
	}
}

func (t *repoTemplateRecord) vcsConnectionID() string {
	if t.VcsConnectionID == nil {
		return ""
	}
	return *t.VcsConnectionID
}

type approvalPolicyAssignment struct {
	Scope     string `json:"scope"`
	ScopeID   string `json:"scopeId"`
	ScopeName string `json:"scopeName,omitempty"`
}

type approvalPolicyRecord struct {
	Policy      repoTemplateRecord         `json:"policy"`
	Assignments []approvalPolicyAssignment `json:"assignments"`
}

func (a *approvalPolicyRecord) assignedTo(scope, id string) bool {
	return slices.ContainsFunc(a.Assignments, func(x approvalPolicyAssignment) bool {
		return x.Scope == scope && x.ScopeID == id
	})
}

func fetchApprovalPolicies(runtime *plugin.Runtime) ([]approvalPolicyRecord, error) {
	return cachedList(runtime, "approvalPolicies", loadApprovalPolicies)
}

func loadApprovalPolicies(runtime *plugin.Runtime) ([]approvalPolicyRecord, error) {
	q, err := orgQuery(runtime)
	if err != nil {
		return nil, err
	}
	var recs []approvalPolicyRecord
	if err := get(runtime, "/approval-policies", q, &recs); err != nil {
		return nil, err
	}
	return recs, nil
}

type mqlEnv0ApprovalPolicyInternal struct {
	cacheVcsConnectionID string
	cacheProjectIDs      []string
}

func newEnv0ApprovalPolicy(runtime *plugin.Runtime, rec *approvalPolicyRecord) (*mqlEnv0ApprovalPolicy, error) {
	args := rec.Policy.args()
	assignments := rec.Assignments
	if assignments == nil {
		assignments = []approvalPolicyAssignment{}
	}
	dicts, err := dictSlice(assignments)
	if err != nil {
		return nil, err
	}
	args["assignments"] = llx.ArrayData(dicts, types.Dict)
	res, err := CreateResource(runtime, "env0.approvalPolicy", args)
	if err != nil {
		return nil, err
	}
	p := res.(*mqlEnv0ApprovalPolicy)
	p.cacheVcsConnectionID = rec.Policy.vcsConnectionID()
	for _, a := range assignments {
		if a.Scope == scopeProject {
			p.cacheProjectIDs = append(p.cacheProjectIDs, a.ScopeID)
		}
	}
	return p, nil
}

func (r *mqlEnv0Organization) approvalPolicies() ([]any, error) {
	recs, err := fetchApprovalPolicies(r.MqlRuntime)
	if err != nil {
		return nil, err
	}
	res := make([]any, 0, len(recs))
	for i := range recs {
		p, err := newEnv0ApprovalPolicy(r.MqlRuntime, &recs[i])
		if err != nil {
			return nil, err
		}
		res = append(res, p)
	}
	return res, nil
}

func (r *mqlEnv0ApprovalPolicy) id() (string, error) {
	return r.Id.Data, nil
}

func (r *mqlEnv0ApprovalPolicy) vcsConnection() (*mqlEnv0VcsConnection, error) {
	v, err := vcsConnectionByID(r.MqlRuntime, r.cacheVcsConnectionID)
	if err != nil {
		return nil, err
	}
	if v == nil {
		r.VcsConnection.State = plugin.StateIsSet | plugin.StateIsNull
	}
	return v, nil
}

func (r *mqlEnv0ApprovalPolicy) projects() ([]any, error) {
	return projectsByID(r.MqlRuntime, r.cacheProjectIDs)
}

// --- custom flows ---------------------------------------------------------

type customFlowScopeRequest struct {
	Scope   string `json:"scope"`
	ScopeID string `json:"scopeId"`
}

type customFlowAssignment struct {
	Scope   string  `json:"scope"`
	ScopeID string  `json:"scopeId"`
	Order   float64 `json:"order"`
}

type customFlowAssignmentRecord struct {
	customFlowAssignment
	BlueprintID        string             `json:"blueprintId"`
	CustomFlowTemplate repoTemplateRecord `json:"customFlowTemplate"`
}

// customFlowRecord is a custom flow with every scope it is assigned to.
type customFlowRecord struct {
	Flow        repoTemplateRecord
	Assignments []customFlowAssignment
}

// fetchCustomFlows reads the custom flows assigned to the organization, to
// every project, and to every template in one request, and groups the
// assignments by flow.
func fetchCustomFlows(runtime *plugin.Runtime) ([]customFlowRecord, error) {
	return cachedList(runtime, "customFlows", loadCustomFlows)
}

func loadCustomFlows(runtime *plugin.Runtime) ([]customFlowRecord, error) {
	org, err := orgID(runtime)
	if err != nil {
		return nil, connection.Classify(err)
	}
	projects, err := fetchProjects(runtime)
	if err != nil {
		return nil, err
	}
	templates, err := fetchTemplates(runtime)
	if err != nil {
		return nil, err
	}
	scopes := make([]customFlowScopeRequest, 0, 1+len(projects)+len(templates))
	scopes = append(scopes, customFlowScopeRequest{Scope: scopeOrganization, ScopeID: org})
	for _, p := range projects {
		scopes = append(scopes, customFlowScopeRequest{Scope: scopeProject, ScopeID: p.ID})
	}
	for _, t := range templates {
		scopes = append(scopes, customFlowScopeRequest{Scope: scopeTemplate, ScopeID: t.ID})
	}
	var recs []customFlowAssignmentRecord
	if err := env0Conn(runtime).Post(contextBG(), "/custom-flow/get-assignments", scopes, &recs); err != nil {
		return nil, connection.Classify(err)
	}
	return groupCustomFlows(recs), nil
}

func groupCustomFlows(recs []customFlowAssignmentRecord) []customFlowRecord {
	byID := map[string]*customFlowRecord{}
	for _, rec := range recs {
		id := rec.BlueprintID
		if id == "" {
			id = rec.CustomFlowTemplate.ID
		}
		if id == "" {
			continue
		}
		flow, ok := byID[id]
		if !ok {
			flow = &customFlowRecord{Flow: rec.CustomFlowTemplate}
			flow.Flow.ID = id
			byID[id] = flow
		}
		flow.Assignments = append(flow.Assignments, rec.customFlowAssignment)
	}
	ids := make([]string, 0, len(byID))
	for id := range byID {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	out := make([]customFlowRecord, 0, len(ids))
	for _, id := range ids {
		out = append(out, *byID[id])
	}
	return out
}

type mqlEnv0CustomFlowInternal struct {
	cacheVcsConnectionID string
	cacheSshKeyIDs       []string
	cacheProjectIDs      []string
	cacheTemplateIDs     []string
}

func newEnv0CustomFlow(runtime *plugin.Runtime, rec *customFlowRecord) (*mqlEnv0CustomFlow, error) {
	args := rec.Flow.args()
	assignments := rec.Assignments
	if assignments == nil {
		assignments = []customFlowAssignment{}
	}
	dicts, err := dictSlice(assignments)
	if err != nil {
		return nil, err
	}
	args["assignments"] = llx.ArrayData(dicts, types.Dict)
	res, err := CreateResource(runtime, "env0.customFlow", args)
	if err != nil {
		return nil, err
	}
	f := res.(*mqlEnv0CustomFlow)
	f.cacheVcsConnectionID = rec.Flow.vcsConnectionID()
	f.cacheSshKeyIDs = sshKeyIDs(rec.Flow.SshKeys)
	for _, a := range assignments {
		switch a.Scope {
		case scopeProject:
			f.cacheProjectIDs = append(f.cacheProjectIDs, a.ScopeID)
		case scopeTemplate:
			f.cacheTemplateIDs = append(f.cacheTemplateIDs, a.ScopeID)
		}
	}
	return f, nil
}

func (r *mqlEnv0Organization) customFlows() ([]any, error) {
	recs, err := fetchCustomFlows(r.MqlRuntime)
	if err != nil {
		return nil, err
	}
	res := make([]any, 0, len(recs))
	for i := range recs {
		f, err := newEnv0CustomFlow(r.MqlRuntime, &recs[i])
		if err != nil {
			return nil, err
		}
		res = append(res, f)
	}
	return res, nil
}

func (r *mqlEnv0CustomFlow) id() (string, error) {
	return r.Id.Data, nil
}

func (r *mqlEnv0CustomFlow) vcsConnection() (*mqlEnv0VcsConnection, error) {
	v, err := vcsConnectionByID(r.MqlRuntime, r.cacheVcsConnectionID)
	if err != nil {
		return nil, err
	}
	if v == nil {
		r.VcsConnection.State = plugin.StateIsSet | plugin.StateIsNull
	}
	return v, nil
}

func (r *mqlEnv0CustomFlow) sshKeys() ([]any, error) {
	return sshKeysByID(r.MqlRuntime, r.cacheSshKeyIDs)
}

func (r *mqlEnv0CustomFlow) projects() ([]any, error) {
	return projectsByID(r.MqlRuntime, r.cacheProjectIDs)
}

func (r *mqlEnv0CustomFlow) templates() ([]any, error) {
	return templatesByID(r.MqlRuntime, r.cacheTemplateIDs)
}

// --- notifications --------------------------------------------------------

// notificationRecord holds a notification endpoint without its destination:
// the struct has no field for `value`, which is a webhook URL for Slack and
// Teams endpoints.
type notificationRecord struct {
	ID        string `json:"id"`
	Name      string `json:"name"`
	Type      string `json:"type"`
	CreatedBy string `json:"createdBy"`
}

func fetchNotifications(runtime *plugin.Runtime) ([]notificationRecord, error) {
	return cachedList(runtime, "notifications", loadNotifications)
}

func loadNotifications(runtime *plugin.Runtime) ([]notificationRecord, error) {
	q, err := orgQuery(runtime)
	if err != nil {
		return nil, err
	}
	var recs []notificationRecord
	if err := get(runtime, "/notifications/endpoints", q, &recs); err != nil {
		return nil, err
	}
	return recs, nil
}

type mqlEnv0NotificationInternal struct {
	cacheCreatedByID string
}

func newEnv0Notification(runtime *plugin.Runtime, rec *notificationRecord) (*mqlEnv0Notification, error) {
	res, err := CreateResource(runtime, "env0.notification", map[string]*llx.RawData{
		"__id": llx.StringData(rec.ID),
		"id":   llx.StringData(rec.ID),
		"name": llx.StringData(rec.Name),
		"type": llx.StringData(rec.Type),
	})
	if err != nil {
		return nil, err
	}
	n := res.(*mqlEnv0Notification)
	n.cacheCreatedByID = rec.CreatedBy
	return n, nil
}

func notificationByID(runtime *plugin.Runtime, id string) (*mqlEnv0Notification, error) {
	if id == "" {
		return nil, nil
	}
	idx, err := indexByID(runtime, "notifications", fetchNotifications, func(r *notificationRecord) string { return r.ID })
	if err != nil {
		return nil, err
	}
	if rec, ok := idx[id]; ok {
		return newEnv0Notification(runtime, rec)
	}
	return nil, nil
}

func (r *mqlEnv0Organization) notifications() ([]any, error) {
	recs, err := fetchNotifications(r.MqlRuntime)
	if err != nil {
		return nil, err
	}
	res := make([]any, 0, len(recs))
	for i := range recs {
		n, err := newEnv0Notification(r.MqlRuntime, &recs[i])
		if err != nil {
			return nil, err
		}
		res = append(res, n)
	}
	return res, nil
}

func (r *mqlEnv0Notification) id() (string, error) {
	return r.Id.Data, nil
}

func (r *mqlEnv0Notification) createdBy() (*mqlEnv0User, error) {
	u, err := userByID(r.MqlRuntime, r.cacheCreatedByID)
	if err != nil {
		return nil, err
	}
	if u == nil {
		r.CreatedBy.State = plugin.StateIsSet | plugin.StateIsNull
	}
	return u, nil
}

// --- SSH keys -------------------------------------------------------------

// sshKeyRecord holds an SSH key without its key material: the struct has no
// field for `value`.
type sshKeyRecord struct {
	ID     string `json:"id"`
	Name   string `json:"name"`
	UserID string `json:"userId"`
}

func fetchSshKeys(runtime *plugin.Runtime) ([]sshKeyRecord, error) {
	return cachedList(runtime, "sshKeys", loadSshKeys)
}

func loadSshKeys(runtime *plugin.Runtime) ([]sshKeyRecord, error) {
	q, err := orgQuery(runtime)
	if err != nil {
		return nil, err
	}
	var recs []sshKeyRecord
	if err := get(runtime, "/ssh-keys", q, &recs); err != nil {
		return nil, err
	}
	return recs, nil
}

type mqlEnv0SshKeyInternal struct {
	cacheUserID string
}

func newEnv0SshKey(runtime *plugin.Runtime, rec *sshKeyRecord) (*mqlEnv0SshKey, error) {
	res, err := CreateResource(runtime, "env0.sshKey", map[string]*llx.RawData{
		"__id": llx.StringData(rec.ID),
		"id":   llx.StringData(rec.ID),
		"name": llx.StringData(rec.Name),
	})
	if err != nil {
		return nil, err
	}
	k := res.(*mqlEnv0SshKey)
	k.cacheUserID = rec.UserID
	return k, nil
}

// sshKeysByID resolves SSH key references, skipping keys that no longer exist.
func sshKeysByID(runtime *plugin.Runtime, ids []string) ([]any, error) {
	res := []any{}
	if len(ids) == 0 {
		return res, nil
	}
	idx, err := indexByID(runtime, "sshKeys", fetchSshKeys, func(r *sshKeyRecord) string { return r.ID })
	if err != nil {
		return nil, err
	}
	for _, id := range ids {
		rec, ok := idx[id]
		if !ok {
			continue
		}
		k, err := newEnv0SshKey(runtime, rec)
		if err != nil {
			return nil, err
		}
		res = append(res, k)
	}
	return res, nil
}

func (r *mqlEnv0Organization) sshKeys() ([]any, error) {
	recs, err := fetchSshKeys(r.MqlRuntime)
	if err != nil {
		return nil, err
	}
	res := make([]any, 0, len(recs))
	for i := range recs {
		k, err := newEnv0SshKey(r.MqlRuntime, &recs[i])
		if err != nil {
			return nil, err
		}
		res = append(res, k)
	}
	return res, nil
}

func (r *mqlEnv0SshKey) id() (string, error) {
	return r.Id.Data, nil
}

func (r *mqlEnv0SshKey) createdBy() (*mqlEnv0User, error) {
	u, err := userByID(r.MqlRuntime, r.cacheUserID)
	if err != nil {
		return nil, err
	}
	if u == nil {
		r.CreatedBy.State = plugin.StateIsSet | plugin.StateIsNull
	}
	return u, nil
}

// --- VCS connections ------------------------------------------------------

type vcsConnectionRecord struct {
	ID          string `json:"id"`
	Name        string `json:"name"`
	Type        string `json:"type"`
	URL         string `json:"url"`
	AccessScope string `json:"accessScope"`
	VcsAgentKey string `json:"vcsAgentKey"`
	CreatedAt   string `json:"createdAt"`
	UpdatedAt   string `json:"updatedAt"`
}

func fetchVcsConnections(runtime *plugin.Runtime) ([]vcsConnectionRecord, error) {
	return cachedList(runtime, "vcsConnections", loadVcsConnections)
}

func loadVcsConnections(runtime *plugin.Runtime) ([]vcsConnectionRecord, error) {
	q, err := orgQuery(runtime)
	if err != nil {
		return nil, err
	}
	var recs []vcsConnectionRecord
	if err := get(runtime, "/vcs/connections", q, &recs); err != nil {
		return nil, err
	}
	return recs, nil
}

type mqlEnv0VcsConnectionInternal struct {
	cacheAgentKey string
}

func newEnv0VcsConnection(runtime *plugin.Runtime, rec *vcsConnectionRecord) (*mqlEnv0VcsConnection, error) {
	res, err := CreateResource(runtime, "env0.vcsConnection", map[string]*llx.RawData{
		"__id":        llx.StringData(rec.ID),
		"id":          llx.StringData(rec.ID),
		"name":        llx.StringData(rec.Name),
		"type":        llx.StringData(rec.Type),
		"url":         llx.StringData(rec.URL),
		"accessScope": llx.StringDataPtr(strPtr(rec.AccessScope)),
		"createdAt":   llx.TimeDataPtr(parseTime(rec.CreatedAt)),
		"updatedAt":   llx.TimeDataPtr(parseTime(rec.UpdatedAt)),
	})
	if err != nil {
		return nil, err
	}
	v := res.(*mqlEnv0VcsConnection)
	v.cacheAgentKey = rec.VcsAgentKey
	return v, nil
}

func vcsConnectionByID(runtime *plugin.Runtime, id string) (*mqlEnv0VcsConnection, error) {
	if id == "" {
		return nil, nil
	}
	idx, err := indexByID(runtime, "vcsConnections", fetchVcsConnections, func(r *vcsConnectionRecord) string { return r.ID })
	if err != nil {
		return nil, err
	}
	if rec, ok := idx[id]; ok {
		return newEnv0VcsConnection(runtime, rec)
	}
	return nil, nil
}

func (r *mqlEnv0Organization) vcsConnections() ([]any, error) {
	recs, err := fetchVcsConnections(r.MqlRuntime)
	if err != nil {
		return nil, err
	}
	res := make([]any, 0, len(recs))
	for i := range recs {
		v, err := newEnv0VcsConnection(r.MqlRuntime, &recs[i])
		if err != nil {
			return nil, err
		}
		res = append(res, v)
	}
	return res, nil
}

func (r *mqlEnv0VcsConnection) id() (string, error) {
	return r.Id.Data, nil
}

func (r *mqlEnv0VcsConnection) agent() (*mqlEnv0Agent, error) {
	a, err := agentByRef(r.MqlRuntime, r.cacheAgentKey)
	if err != nil {
		return nil, err
	}
	if a == nil {
		r.Agent.State = plugin.StateIsSet | plugin.StateIsNull
	}
	return a, nil
}
