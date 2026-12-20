// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"net/url"
	"slices"
	"sync"

	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/env0/connection"
	"go.mondoo.com/mql/types"
)

// --- templates ------------------------------------------------------------

type sshKeyRef struct {
	ID   string `json:"id"`
	Name string `json:"name"`
}

type retryConfig struct {
	Times      int    `json:"times"`
	ErrorRegex string `json:"errorRegex"`
}

type templateRecord struct {
	ID                   string      `json:"id"`
	Name                 string      `json:"name"`
	Description          string      `json:"description"`
	Type                 string      `json:"type"`
	Repository           string      `json:"repository"`
	Revision             string      `json:"revision"`
	Path                 string      `json:"path"`
	FileName             string      `json:"fileName"`
	HelmChartName        string      `json:"helmChartName"`
	TerraformVersion     string      `json:"terraformVersion"`
	OpentofuVersion      string      `json:"opentofuVersion"`
	TerragruntVersion    string      `json:"terragruntVersion"`
	TerragruntTfBinary   string      `json:"terragruntTfBinary"`
	PulumiVersion        string      `json:"pulumiVersion"`
	AnsibleVersion       string      `json:"ansibleVersion"`
	IsTerragruntRunAll   bool        `json:"isTerragruntRunAll"`
	IsGitLab             bool        `json:"isGitLab"`
	IsGitLabEnterprise   bool        `json:"isGitLabEnterprise"`
	IsGitHubEnterprise   bool        `json:"isGitHubEnterprise"`
	IsBitbucketServer    bool        `json:"isBitbucketServer"`
	IsAzureDevOps        bool        `json:"isAzureDevOps"`
	IsHelmRepository     bool        `json:"isHelmRepository"`
	GithubInstallationID *float64    `json:"githubInstallationId"`
	TokenName            string      `json:"tokenName"`
	BitbucketClientKey   present     `json:"bitbucketClientKey"`
	VcsConnectionID      *string     `json:"vcsConnectionId"`
	SshKeys              []sshKeyRef `json:"sshKeys"`
	Retry                struct {
		OnDeploy  *retryConfig `json:"onDeploy"`
		OnDestroy *retryConfig `json:"onDestroy"`
	} `json:"retry"`
	IsAllProjects bool                `json:"isAllProjects"`
	ProjectIDs    []string            `json:"projectIds"`
	Tags          map[string][]string `json:"tags"`
	IsDeleted     bool                `json:"isDeleted"`
	CreatedAt     string              `json:"createdAt"`
	UpdatedAt     string              `json:"updatedAt"`
}

// nonDeployableTemplateTypes are blueprint types the template list returns
// that are not templates: approval policies and custom flows are stored as
// blueprints too, and have their own resources.
var nonDeployableTemplateTypes = map[string]bool{
	"approval-policy": true,
	"custom-flow":     true,
}

func fetchTemplates(runtime *plugin.Runtime) ([]templateRecord, error) {
	return cachedList(runtime, "templates", loadTemplates)
}

func loadTemplates(runtime *plugin.Runtime) ([]templateRecord, error) {
	q, err := orgQuery(runtime)
	if err != nil {
		return nil, err
	}
	var recs []templateRecord
	if err := get(runtime, "/blueprints", q, &recs); err != nil {
		return nil, err
	}
	return slices.DeleteFunc(recs, func(t templateRecord) bool {
		return t.IsDeleted || nonDeployableTemplateTypes[t.Type]
	}), nil
}

type mqlEnv0TemplateInternal struct {
	cacheVcsConnectionID string
	cacheSshKeyIDs       []string
	cacheProjectIDs      []string
}

func sshKeyIDs(refs []sshKeyRef) []string {
	ids := make([]string, 0, len(refs))
	for _, k := range refs {
		ids = append(ids, k.ID)
	}
	return ids
}

func newEnv0Template(runtime *plugin.Runtime, rec *templateRecord) (*mqlEnv0Template, error) {
	var tags any = map[string]any{}
	if rec.Tags != nil {
		d, err := toDict(rec.Tags)
		if err != nil {
			return nil, err
		}
		tags = d
	}
	args := map[string]*llx.RawData{
		"__id":                    llx.StringData(rec.ID),
		"id":                      llx.StringData(rec.ID),
		"name":                    llx.StringData(rec.Name),
		"description":             llx.StringData(rec.Description),
		"type":                    llx.StringData(rec.Type),
		"repository":              llx.StringData(rec.Repository),
		"revision":                llx.StringData(rec.Revision),
		"path":                    llx.StringData(rec.Path),
		"fileName":                llx.StringDataPtr(strPtr(rec.FileName)),
		"helmChartName":           llx.StringDataPtr(strPtr(rec.HelmChartName)),
		"terraformVersion":        llx.StringDataPtr(strPtr(rec.TerraformVersion)),
		"opentofuVersion":         llx.StringDataPtr(strPtr(rec.OpentofuVersion)),
		"terragruntVersion":       llx.StringDataPtr(strPtr(rec.TerragruntVersion)),
		"terragruntTfBinary":      llx.StringDataPtr(strPtr(rec.TerragruntTfBinary)),
		"pulumiVersion":           llx.StringDataPtr(strPtr(rec.PulumiVersion)),
		"ansibleVersion":          llx.StringDataPtr(strPtr(rec.AnsibleVersion)),
		"terragruntRunAllEnabled": llx.BoolData(rec.IsTerragruntRunAll),
		"vcsProvider":             llx.StringDataPtr(rec.vcsFlags().provider()),
		"helmRepository":          llx.BoolData(rec.IsHelmRepository),
		"githubInstallationId":    llx.IntDataPtr(floatToIntPtr(rec.GithubInstallationID)),
		"tokenName":               llx.StringDataPtr(strPtr(rec.TokenName)),
		"allProjects":             llx.BoolData(rec.IsAllProjects),
		"tags":                    llx.DictData(tags),
		"createdAt":               llx.TimeDataPtr(parseTime(rec.CreatedAt)),
		"updatedAt":               llx.TimeDataPtr(parseTime(rec.UpdatedAt)),
	}
	args["retriesOnDeploy"], args["retryOnDeployOnlyWhenMatchesRegex"] = retryArgs(rec.Retry.OnDeploy)
	args["retriesOnDestroy"], args["retryOnDestroyOnlyWhenMatchesRegex"] = retryArgs(rec.Retry.OnDestroy)

	res, err := CreateResource(runtime, "env0.template", args)
	if err != nil {
		return nil, err
	}
	t := res.(*mqlEnv0Template)
	if rec.VcsConnectionID != nil {
		t.cacheVcsConnectionID = *rec.VcsConnectionID
	}
	t.cacheSshKeyIDs = sshKeyIDs(rec.SshKeys)
	t.cacheProjectIDs = rec.ProjectIDs
	return t, nil
}

func (t *templateRecord) vcsFlags() vcsFlags {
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

// retryArgs maps a retry setting to its count and pattern. No setting means
// no retries: a count of 0 and a null pattern.
func retryArgs(rc *retryConfig) (*llx.RawData, *llx.RawData) {
	if rc == nil {
		return llx.IntData(0), llx.NilData
	}
	return llx.IntData(rc.Times), llx.StringDataPtr(strPtr(rc.ErrorRegex))
}

func templateByID(runtime *plugin.Runtime, id string) (*mqlEnv0Template, error) {
	if id == "" {
		return nil, nil
	}
	idx, err := indexByID(runtime, "templates", fetchTemplates, func(r *templateRecord) string { return r.ID })
	if err != nil {
		return nil, err
	}
	if rec, ok := idx[id]; ok {
		return newEnv0Template(runtime, rec)
	}
	return nil, nil
}

// templatesByID resolves a list of template IDs, skipping IDs the API key
// cannot see.
func templatesByID(runtime *plugin.Runtime, ids []string) ([]any, error) {
	res := []any{}
	for _, id := range ids {
		t, err := templateByID(runtime, id)
		if err != nil {
			return nil, err
		}
		if t != nil {
			res = append(res, t)
		}
	}
	return res, nil
}

func (r *mqlEnv0Organization) templates() ([]any, error) {
	recs, err := fetchTemplates(r.MqlRuntime)
	if err != nil {
		return nil, err
	}
	res := make([]any, 0, len(recs))
	for i := range recs {
		t, err := newEnv0Template(r.MqlRuntime, &recs[i])
		if err != nil {
			return nil, err
		}
		res = append(res, t)
	}
	return res, nil
}

func (r *mqlEnv0Project) templates() ([]any, error) {
	recs, err := fetchTemplates(r.MqlRuntime)
	if err != nil {
		return nil, err
	}
	res := []any{}
	for i := range recs {
		if !recs[i].IsAllProjects && !slices.Contains(recs[i].ProjectIDs, r.Id.Data) {
			continue
		}
		t, err := newEnv0Template(r.MqlRuntime, &recs[i])
		if err != nil {
			return nil, err
		}
		res = append(res, t)
	}
	return res, nil
}

func (r *mqlEnv0Template) id() (string, error) {
	return r.Id.Data, nil
}

func (r *mqlEnv0Template) vcsConnection() (*mqlEnv0VcsConnection, error) {
	v, err := vcsConnectionByID(r.MqlRuntime, r.cacheVcsConnectionID)
	if err != nil {
		return nil, err
	}
	if v == nil {
		r.VcsConnection.State = plugin.StateIsSet | plugin.StateIsNull
	}
	return v, nil
}

func (r *mqlEnv0Template) sshKeys() ([]any, error) {
	return sshKeysByID(r.MqlRuntime, r.cacheSshKeyIDs)
}

func (r *mqlEnv0Template) projects() ([]any, error) {
	if r.AllProjects.Data {
		recs, err := fetchProjects(r.MqlRuntime)
		if err != nil {
			return nil, err
		}
		ids := make([]string, 0, len(recs))
		for i := range recs {
			ids = append(ids, recs[i].ID)
		}
		return projectsByID(r.MqlRuntime, ids)
	}
	return projectsByID(r.MqlRuntime, r.cacheProjectIDs)
}

func (r *mqlEnv0Template) configurationVariables() ([]any, error) {
	return configurationVariables(r.MqlRuntime, scopeTemplate, "blueprintId", r.Id.Data)
}

// --- environments ---------------------------------------------------------

// environmentExcludeFields drops the heavy parts of the latest deployment log
// (plan, resources, variables, cost estimation) that the list would otherwise
// carry for every environment.
const environmentExcludeFields = "latestDeploymentLog.plan,latestDeploymentLog.resources," +
	"latestDeploymentLog.variables,latestDeploymentLog.gitMetadata,latestDeploymentLog.providerVersions," +
	"latestDeploymentLog.moduleVersions,latestDeploymentLog.stateFileHash,latestDeploymentLog.driftCause," +
	"latestDeploymentLog.costEstimation,latestDeploymentLog.output,latestDeploymentLog.iacScan"

type deploymentLogRecord struct {
	ID                string `json:"id"`
	Type              string `json:"type"`
	Status            string `json:"status"`
	StartedAt         string `json:"startedAt"`
	StartedBy         string `json:"startedBy"`
	BlueprintRevision string `json:"blueprintRevision"`
}

type environmentRecord struct {
	ID                          string               `json:"id"`
	Name                        string               `json:"name"`
	ProjectID                   string               `json:"projectId"`
	UserID                      string               `json:"userId"`
	BlueprintID                 string               `json:"blueprintId"`
	WorkspaceName               string               `json:"workspaceName"`
	Status                      string               `json:"status"`
	DriftStatus                 string               `json:"driftStatus"`
	RequiresApproval            *bool                `json:"requiresApproval"`
	ContinuousDeployment        *bool                `json:"continuousDeployment"`
	PullRequestPlanDeployments  *bool                `json:"pullRequestPlanDeployments"`
	AutoDeployOnPathChangesOnly *bool                `json:"autoDeployOnPathChangesOnly"`
	AutoDeployByCustomGlob      string               `json:"autoDeployByCustomGlob"`
	VcsPrCommentsEnabled        bool                 `json:"vcsPrCommentsEnabled"`
	LifespanEndAt               string               `json:"lifespanEndAt"`
	IsRemoteBackend             *bool                `json:"isRemoteBackend"`
	IsRemoteApplyEnabled        bool                 `json:"isRemoteApplyEnabled"`
	IsArchived                  *bool                `json:"isArchived"`
	IsLocked                    bool                 `json:"isLocked"`
	K8sNamespace                string               `json:"k8sNamespace"`
	TerragruntWorkingDirectory  string               `json:"terragruntWorkingDirectory"`
	Tags                        map[string][]string  `json:"tags"`
	OwnerTeamID                 *string              `json:"ownerTeamId"`
	LatestDeploymentLog         *deploymentLogRecord `json:"latestDeploymentLog"`
	CreatedAt                   string               `json:"createdAt"`
	UpdatedAt                   string               `json:"updatedAt"`
}

func fetchEnvironments(runtime *plugin.Runtime) ([]environmentRecord, error) {
	return cachedList(runtime, "environments", loadEnvironments)
}

func loadEnvironments(runtime *plugin.Runtime) ([]environmentRecord, error) {
	q, err := orgQuery(runtime)
	if err != nil {
		return nil, err
	}
	q.Set("excludeFields", environmentExcludeFields)
	recs, err := connection.GetOffsetPaged(contextBG(), env0Conn(runtime), "/environments", q,
		func(e *environmentRecord) string { return e.ID })
	if err != nil {
		return nil, connection.Classify(err)
	}
	return recs, nil
}

type mqlEnv0EnvironmentInternal struct {
	cacheProjectID      string
	cacheTemplateID     string
	cacheUserID         string
	cacheOwnerTeamID    string
	cacheLastDeployerID string

	driftOnce sync.Once
	drift     *driftDetectionRecord
	driftErr  error
}

func boolOr(b *bool, def bool) bool {
	if b == nil {
		return def
	}
	return *b
}

func newEnv0Environment(runtime *plugin.Runtime, rec *environmentRecord) (*mqlEnv0Environment, error) {
	var tags any = map[string]any{}
	if rec.Tags != nil {
		d, err := toDict(rec.Tags)
		if err != nil {
			return nil, err
		}
		tags = d
	}
	var last deploymentLogRecord
	if rec.LatestDeploymentLog != nil {
		last = *rec.LatestDeploymentLog
	}
	res, err := CreateResource(runtime, "env0.environment", map[string]*llx.RawData{
		"__id":                        llx.StringData(rec.ID),
		"id":                          llx.StringData(rec.ID),
		"name":                        llx.StringData(rec.Name),
		"status":                      llx.StringData(rec.Status),
		"driftStatus":                 llx.StringDataPtr(strPtr(rec.DriftStatus)),
		"requiresApproval":            llx.BoolDataPtr(rec.RequiresApproval),
		"deployOnPush":                llx.BoolData(boolOr(rec.ContinuousDeployment, false)),
		"runPlanOnPullRequests":       llx.BoolData(boolOr(rec.PullRequestPlanDeployments, false)),
		"autoDeployOnPathChangesOnly": llx.BoolData(boolOr(rec.AutoDeployOnPathChangesOnly, false)),
		"autoDeployByCustomGlob":      llx.StringDataPtr(strPtr(rec.AutoDeployByCustomGlob)),
		"vcsPrCommentsEnabled":        llx.BoolData(rec.VcsPrCommentsEnabled),
		"ttlExpiresAt":                llx.TimeDataPtr(parseTime(rec.LifespanEndAt)),
		"workspace":                   llx.StringDataPtr(strPtr(rec.WorkspaceName)),
		"remoteBackendEnabled":        llx.BoolData(boolOr(rec.IsRemoteBackend, false)),
		"remoteApplyEnabled":          llx.BoolData(rec.IsRemoteApplyEnabled),
		"archived":                    llx.BoolData(boolOr(rec.IsArchived, false)),
		"locked":                      llx.BoolData(rec.IsLocked),
		"k8sNamespace":                llx.StringDataPtr(strPtr(rec.K8sNamespace)),
		"terragruntWorkingDirectory":  llx.StringDataPtr(strPtr(rec.TerragruntWorkingDirectory)),
		"tags":                        llx.DictData(tags),
		"lastDeploymentType":          llx.StringDataPtr(strPtr(last.Type)),
		"lastDeploymentStatus":        llx.StringDataPtr(strPtr(last.Status)),
		"lastDeployedAt":              llx.TimeDataPtr(parseTime(last.StartedAt)),
		"lastDeploymentRevision":      llx.StringDataPtr(strPtr(last.BlueprintRevision)),
		"createdAt":                   llx.TimeDataPtr(parseTime(rec.CreatedAt)),
		"updatedAt":                   llx.TimeDataPtr(parseTime(rec.UpdatedAt)),
	})
	if err != nil {
		return nil, err
	}
	e := res.(*mqlEnv0Environment)
	e.cacheProjectID = rec.ProjectID
	e.cacheTemplateID = rec.BlueprintID
	e.cacheUserID = rec.UserID
	if rec.OwnerTeamID != nil {
		e.cacheOwnerTeamID = *rec.OwnerTeamID
	}
	e.cacheLastDeployerID = last.StartedBy
	return e, nil
}

func environmentByID(runtime *plugin.Runtime, id string) (*mqlEnv0Environment, error) {
	if id == "" {
		return nil, nil
	}
	idx, err := indexByID(runtime, "environments", fetchEnvironments, func(r *environmentRecord) string { return r.ID })
	if err != nil {
		return nil, err
	}
	if rec, ok := idx[id]; ok {
		return newEnv0Environment(runtime, rec)
	}
	return nil, nil
}

func (r *mqlEnv0Organization) environments() ([]any, error) {
	recs, err := fetchEnvironments(r.MqlRuntime)
	if err != nil {
		return nil, err
	}
	res := make([]any, 0, len(recs))
	for i := range recs {
		e, err := newEnv0Environment(r.MqlRuntime, &recs[i])
		if err != nil {
			return nil, err
		}
		res = append(res, e)
	}
	return res, nil
}

func (r *mqlEnv0Project) environments() ([]any, error) {
	byProject, err := groupBy(r.MqlRuntime, "environmentsByProject", fetchEnvironments, func(e *environmentRecord) []string { return []string{e.ProjectID} })
	if err != nil {
		return nil, err
	}
	recs := byProject[r.Id.Data]
	res := make([]any, 0, len(recs))
	for _, rec := range recs {
		e, err := newEnv0Environment(r.MqlRuntime, rec)
		if err != nil {
			return nil, err
		}
		res = append(res, e)
	}
	return res, nil
}

func (r *mqlEnv0Environment) id() (string, error) {
	return r.Id.Data, nil
}

// driftDetectionRecord is the drift detection schedule of an environment.
type driftDetectionRecord struct {
	Cron                 string `json:"cron"`
	Enabled              bool   `json:"enabled"`
	AutoDriftRemediation string `json:"autoDriftRemediation"`
}

func (r *mqlEnv0Environment) fetchDrift() (*driftDetectionRecord, error) {
	r.driftOnce.Do(func() {
		var rec driftDetectionRecord
		err := get(r.MqlRuntime, "/scheduling/drift-detection/environments/"+url.PathEscape(r.Id.Data), nil, &rec)
		if err != nil {
			if connection.IsNotFound(err) {
				// No schedule was ever set: drift detection is off.
				r.drift = &driftDetectionRecord{}
				return
			}
			r.driftErr = err
			return
		}
		r.drift = &rec
	})
	return r.drift, r.driftErr
}

func (r *mqlEnv0Environment) driftDetectionEnabled() (bool, error) {
	d, err := r.fetchDrift()
	if err != nil {
		return false, err
	}
	return d.Enabled, nil
}

func (r *mqlEnv0Environment) driftDetectionCron() (string, error) {
	d, err := r.fetchDrift()
	if err != nil {
		return "", err
	}
	if !d.Enabled || d.Cron == "" {
		r.DriftDetectionCron.State = plugin.StateIsSet | plugin.StateIsNull
		return "", nil
	}
	return d.Cron, nil
}

func (r *mqlEnv0Environment) autoDriftRemediation() (string, error) {
	d, err := r.fetchDrift()
	if err != nil {
		return "", err
	}
	if !d.Enabled || d.AutoDriftRemediation == "" {
		r.AutoDriftRemediation.State = plugin.StateIsSet | plugin.StateIsNull
		return "", nil
	}
	return d.AutoDriftRemediation, nil
}

func (r *mqlEnv0Environment) project() (*mqlEnv0Project, error) {
	p, err := projectByID(r.MqlRuntime, r.cacheProjectID)
	if err != nil {
		return nil, err
	}
	if p == nil {
		r.Project.State = plugin.StateIsSet | plugin.StateIsNull
	}
	return p, nil
}

func (r *mqlEnv0Environment) template() (*mqlEnv0Template, error) {
	t, err := templateByID(r.MqlRuntime, r.cacheTemplateID)
	if err != nil {
		return nil, err
	}
	if t == nil {
		r.Template.State = plugin.StateIsSet | plugin.StateIsNull
	}
	return t, nil
}

func (r *mqlEnv0Environment) createdBy() (*mqlEnv0User, error) {
	u, err := userByID(r.MqlRuntime, r.cacheUserID)
	if err != nil {
		return nil, err
	}
	if u == nil {
		r.CreatedBy.State = plugin.StateIsSet | plugin.StateIsNull
	}
	return u, nil
}

func (r *mqlEnv0Environment) lastDeployedBy() (*mqlEnv0User, error) {
	u, err := userByID(r.MqlRuntime, r.cacheLastDeployerID)
	if err != nil {
		return nil, err
	}
	if u == nil {
		r.LastDeployedBy.State = plugin.StateIsSet | plugin.StateIsNull
	}
	return u, nil
}

func (r *mqlEnv0Environment) ownerTeam() (*mqlEnv0Team, error) {
	t, err := teamByID(r.MqlRuntime, r.cacheOwnerTeamID)
	if err != nil {
		return nil, err
	}
	if t == nil {
		r.OwnerTeam.State = plugin.StateIsSet | plugin.StateIsNull
	}
	return t, nil
}

func (r *mqlEnv0Environment) configurationVariables() ([]any, error) {
	return configurationVariables(r.MqlRuntime, scopeEnvironment, "environmentId", r.Id.Data)
}

func (r *mqlEnv0Environment) teamRoleAssignments() ([]any, error) {
	return teamRoleAssignments(r.MqlRuntime, scopeEnvironment, r.Id.Data)
}

func (r *mqlEnv0Environment) userRoleAssignments() ([]any, error) {
	return environmentUserRoleAssignments(r.MqlRuntime, r.Id.Data)
}

// --- configuration variables ----------------------------------------------

const (
	scopeGlobal   = "GLOBAL"
	scopeTemplate = "BLUEPRINT"
)

// configurationVariableRecord decodes a variable without its value: the
// struct has no field for `value` or `overwrites`, so neither a secret nor a
// plain value is ever held by the provider.
type configurationVariableRecord struct {
	ID          string `json:"id"`
	Name        string `json:"name"`
	Description string `json:"description"`
	Scope       string `json:"scope"`
	ScopeID     string `json:"scopeId"`
	Type        *int   `json:"type"`
	IsSensitive *bool  `json:"isSensitive"`
	IsReadonly  *bool  `json:"isReadonly"`
	IsRequired  *bool  `json:"isRequired"`
	Regex       string `json:"regex"`
	Schema      *struct {
		Enum   []string `json:"enum"`
		Format string   `json:"format"`
	} `json:"schema"`
}

// variableType names the numeric variable type the API returns.
func variableType(t *int) *string {
	if t == nil {
		return nil
	}
	var s string
	switch *t {
	case 0:
		s = "environment"
	case 1:
		s = "terraform"
	default:
		return nil
	}
	return &s
}

type mqlEnv0ConfigurationVariableInternal struct {
	cacheScopeID string
}

// configurationVariables lists the variables set on one scope. The API also
// returns the variables a scope inherits from the scopes above it, so the
// list is narrowed to the variables whose own scope is the one asked for.
func configurationVariables(runtime *plugin.Runtime, scope, queryKey, scopeID string) ([]any, error) {
	q, err := orgQuery(runtime)
	if err != nil {
		return nil, err
	}
	if queryKey != "" {
		q.Set(queryKey, scopeID)
	}
	var recs []configurationVariableRecord
	if err := get(runtime, "/configuration", q, &recs); err != nil {
		return nil, err
	}
	res := []any{}
	for i := range recs {
		rec := &recs[i]
		if rec.Scope != scope {
			continue
		}
		if scope != scopeGlobal && rec.ScopeID != scopeID {
			continue
		}
		v, err := newEnv0ConfigurationVariable(runtime, rec)
		if err != nil {
			return nil, err
		}
		res = append(res, v)
	}
	return res, nil
}

func newEnv0ConfigurationVariable(runtime *plugin.Runtime, rec *configurationVariableRecord) (*mqlEnv0ConfigurationVariable, error) {
	enum := []string{}
	format := ""
	if rec.Schema != nil {
		if rec.Schema.Enum != nil {
			enum = rec.Schema.Enum
		}
		format = rec.Schema.Format
	}
	res, err := CreateResource(runtime, "env0.configurationVariable", map[string]*llx.RawData{
		"__id":        llx.StringData(rec.ID),
		"id":          llx.StringData(rec.ID),
		"name":        llx.StringData(rec.Name),
		"description": llx.StringData(rec.Description),
		"scope":       llx.StringData(rec.Scope),
		"type":        llx.StringDataPtr(variableType(rec.Type)),
		"sensitive":   llx.BoolData(boolOr(rec.IsSensitive, false)),
		"readOnly":    llx.BoolData(boolOr(rec.IsReadonly, false)),
		"required":    llx.BoolData(boolOr(rec.IsRequired, false)),
		"regex":       llx.StringDataPtr(strPtr(rec.Regex)),
		"format":      llx.StringDataPtr(strPtr(format)),
		"enumValues":  llx.ArrayData(strSliceToAny(enum), types.String),
	})
	if err != nil {
		return nil, err
	}
	v := res.(*mqlEnv0ConfigurationVariable)
	v.cacheScopeID = rec.ScopeID
	return v, nil
}

func (r *mqlEnv0Organization) configurationVariables() ([]any, error) {
	return configurationVariables(r.MqlRuntime, scopeGlobal, "", "")
}

func (r *mqlEnv0Project) configurationVariables() ([]any, error) {
	return configurationVariables(r.MqlRuntime, scopeProject, "projectId", r.Id.Data)
}

func (r *mqlEnv0ConfigurationVariable) id() (string, error) {
	return r.Id.Data, nil
}

func (r *mqlEnv0ConfigurationVariable) project() (*mqlEnv0Project, error) {
	if r.Scope.Data != scopeProject {
		r.Project.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	p, err := projectByID(r.MqlRuntime, r.cacheScopeID)
	if err != nil {
		return nil, err
	}
	if p == nil {
		r.Project.State = plugin.StateIsSet | plugin.StateIsNull
	}
	return p, nil
}

func (r *mqlEnv0ConfigurationVariable) template() (*mqlEnv0Template, error) {
	if r.Scope.Data != scopeTemplate {
		r.Template.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	t, err := templateByID(r.MqlRuntime, r.cacheScopeID)
	if err != nil {
		return nil, err
	}
	if t == nil {
		r.Template.State = plugin.StateIsSet | plugin.StateIsNull
	}
	return t, nil
}

func (r *mqlEnv0ConfigurationVariable) environment() (*mqlEnv0Environment, error) {
	if r.Scope.Data != scopeEnvironment {
		r.Environment.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	e, err := environmentByID(r.MqlRuntime, r.cacheScopeID)
	if err != nil {
		return nil, err
	}
	if e == nil {
		r.Environment.State = plugin.StateIsSet | plugin.StateIsNull
	}
	return e, nil
}
