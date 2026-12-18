// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"net/url"
	"slices"

	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/env0/connection"
	"go.mondoo.com/mql/types"
)

// --- projects -------------------------------------------------------------

type projectRecord struct {
	ID              string   `json:"id"`
	Name            string   `json:"name"`
	Description     string   `json:"description"`
	Tags            []string `json:"tags"`
	IsArchived      bool     `json:"isArchived"`
	Hierarchy       string   `json:"hierarchy"`
	ParentProjectID string   `json:"parentProjectId"`
}

func fetchProjects(runtime *plugin.Runtime) ([]projectRecord, error) {
	return cachedList(runtime, "projects", loadProjects)
}

func loadProjects(runtime *plugin.Runtime) ([]projectRecord, error) {
	q, err := orgQuery(runtime)
	if err != nil {
		return nil, err
	}
	var recs []projectRecord
	if err := get(runtime, "/projects", q, &recs); err != nil {
		return nil, err
	}
	return recs, nil
}

type mqlEnv0ProjectInternal struct {
	cacheParentID string
}

func newEnv0Project(runtime *plugin.Runtime, rec *projectRecord) (*mqlEnv0Project, error) {
	tags := rec.Tags
	if tags == nil {
		tags = []string{}
	}
	res, err := CreateResource(runtime, "env0.project", map[string]*llx.RawData{
		"__id":        llx.StringData(rec.ID),
		"id":          llx.StringData(rec.ID),
		"name":        llx.StringData(rec.Name),
		"description": llx.StringData(rec.Description),
		"tags":        llx.ArrayData(strSliceToAny(tags), types.String),
		"archived":    llx.BoolData(rec.IsArchived),
		"hierarchy":   llx.StringData(rec.Hierarchy),
	})
	if err != nil {
		return nil, err
	}
	p := res.(*mqlEnv0Project)
	p.cacheParentID = rec.ParentProjectID
	return p, nil
}

func projectByID(runtime *plugin.Runtime, id string) (*mqlEnv0Project, error) {
	if id == "" {
		return nil, nil
	}
	idx, err := indexByID(runtime, "projects", fetchProjects, func(r *projectRecord) string { return r.ID })
	if err != nil {
		return nil, err
	}
	if rec, ok := idx[id]; ok {
		return newEnv0Project(runtime, rec)
	}
	return nil, nil
}

// projectsByID resolves a list of project IDs, skipping IDs the API key cannot
// see.
func projectsByID(runtime *plugin.Runtime, ids []string) ([]any, error) {
	res := []any{}
	for _, id := range ids {
		p, err := projectByID(runtime, id)
		if err != nil {
			return nil, err
		}
		if p != nil {
			res = append(res, p)
		}
	}
	return res, nil
}

func (r *mqlEnv0Organization) projects() ([]any, error) {
	recs, err := fetchProjects(r.MqlRuntime)
	if err != nil {
		return nil, err
	}
	res := make([]any, 0, len(recs))
	for i := range recs {
		p, err := newEnv0Project(r.MqlRuntime, &recs[i])
		if err != nil {
			return nil, err
		}
		res = append(res, p)
	}
	return res, nil
}

func (r *mqlEnv0Project) id() (string, error) {
	return r.Id.Data, nil
}

func (r *mqlEnv0Project) parentProject() (*mqlEnv0Project, error) {
	p, err := projectByID(r.MqlRuntime, r.cacheParentID)
	if err != nil {
		return nil, err
	}
	if p == nil {
		r.ParentProject.State = plugin.StateIsSet | plugin.StateIsNull
	}
	return p, nil
}

func (r *mqlEnv0Project) subProjects() ([]any, error) {
	byParent, err := groupBy(r.MqlRuntime, "projectsByParent", fetchProjects, func(p *projectRecord) []string { return []string{p.ParentProjectID} })
	if err != nil {
		return nil, err
	}
	children := byParent[r.Id.Data]
	res := make([]any, 0, len(children))
	for _, rec := range children {
		p, err := newEnv0Project(r.MqlRuntime, rec)
		if err != nil {
			return nil, err
		}
		res = append(res, p)
	}
	return res, nil
}

func (r *mqlEnv0Project) teamRoleAssignments() ([]any, error) {
	return teamRoleAssignments(r.MqlRuntime, scopeProject, r.Id.Data)
}

func (r *mqlEnv0Project) userRoleAssignments() ([]any, error) {
	return projectUserRoleAssignments(r.MqlRuntime, r.Id.Data)
}

// --- project policy -------------------------------------------------------

type projectPolicyRecord struct {
	ID                          string   `json:"id"`
	ProjectID                   string   `json:"projectId"`
	RequiresApprovalDefault     bool     `json:"requiresApprovalDefault"`
	DriftDetectionEnabled       bool     `json:"driftDetectionEnabled"`
	DriftDetectionCron          string   `json:"driftDetectionCron"`
	AutoDriftRemediation        string   `json:"autoDriftRemediation"`
	MaxTtl                      *string  `json:"maxTtl"`
	DefaultTtl                  *string  `json:"defaultTtl"`
	NumberOfEnvironments        *float64 `json:"numberOfEnvironments"`
	NumberOfEnvironmentsTotal   *float64 `json:"numberOfEnvironmentsTotal"`
	DisableDestroyEnvironments  bool     `json:"disableDestroyEnvironments"`
	ForceRemoteBackend          bool     `json:"forceRemoteBackend"`
	IncludeCostEstimation       bool     `json:"includeCostEstimation"`
	SkipApplyWhenPlanIsEmpty    bool     `json:"skipApplyWhenPlanIsEmpty"`
	SkipRedundantDeployments    bool     `json:"skipRedundantDeployments"`
	RunPullRequestPlanDefault   bool     `json:"runPullRequestPlanDefault"`
	ContinuousDeploymentDefault bool     `json:"continuousDeploymentDefault"`
	VcsPrCommentsEnabledDefault bool     `json:"vcsPrCommentsEnabledDefault"`
	OutputsAsInputsEnabled      bool     `json:"outputsAsInputsEnabled"`
	ForceCheckoutOnTtlDestroy   bool     `json:"forceCheckoutOnTtlDestroy"`
}

func floatToIntPtr(f *float64) *int64 {
	if f == nil {
		return nil
	}
	v := int64(*f)
	return &v
}

func (r *mqlEnv0Project) policy() (*mqlEnv0ProjectPolicy, error) {
	var rec projectPolicyRecord
	q := url.Values{"projectId": []string{r.Id.Data}}
	if err := get(r.MqlRuntime, "/policies", q, &rec); err != nil {
		return nil, err
	}
	id := rec.ID
	if id == "" {
		id = "projectPolicy/" + r.Id.Data
	}
	res, err := CreateResource(r.MqlRuntime, "env0.projectPolicy", map[string]*llx.RawData{
		"__id":                        llx.StringData(id),
		"id":                          llx.StringData(rec.ID),
		"requiresApprovalDefault":     llx.BoolData(rec.RequiresApprovalDefault),
		"driftDetectionEnabled":       llx.BoolData(rec.DriftDetectionEnabled),
		"driftDetectionCron":          llx.StringDataPtr(strPtr(rec.DriftDetectionCron)),
		"autoDriftRemediation":        llx.StringDataPtr(strPtr(rec.AutoDriftRemediation)),
		"maxTtl":                      llx.StringDataPtr(rec.MaxTtl),
		"maxTtlHours":                 llx.IntDataPtr(ttlHours(rec.MaxTtl)),
		"defaultTtl":                  llx.StringDataPtr(rec.DefaultTtl),
		"defaultTtlHours":             llx.IntDataPtr(ttlHours(rec.DefaultTtl)),
		"numberOfEnvironments":        llx.IntDataPtr(floatToIntPtr(rec.NumberOfEnvironments)),
		"numberOfEnvironmentsTotal":   llx.IntDataPtr(floatToIntPtr(rec.NumberOfEnvironmentsTotal)),
		"destroyEnvironmentsDisabled": llx.BoolData(rec.DisableDestroyEnvironments),
		"forceRemoteBackend":          llx.BoolData(rec.ForceRemoteBackend),
		"includeCostEstimation":       llx.BoolData(rec.IncludeCostEstimation),
		"skipApplyWhenPlanIsEmpty":    llx.BoolData(rec.SkipApplyWhenPlanIsEmpty),
		"skipRedundantDeployments":    llx.BoolData(rec.SkipRedundantDeployments),
		"runPullRequestPlanDefault":   llx.BoolData(rec.RunPullRequestPlanDefault),
		"continuousDeploymentDefault": llx.BoolData(rec.ContinuousDeploymentDefault),
		"vcsPrCommentsEnabledDefault": llx.BoolData(rec.VcsPrCommentsEnabledDefault),
		"outputsAsInputsEnabled":      llx.BoolData(rec.OutputsAsInputsEnabled),
		"forceCheckoutOnTtlDestroy":   llx.BoolData(rec.ForceCheckoutOnTtlDestroy),
	})
	if err != nil {
		return nil, err
	}
	return res.(*mqlEnv0ProjectPolicy), nil
}

func (r *mqlEnv0ProjectPolicy) id() (string, error) {
	return r.Id.Data, nil
}

// --- project budget -------------------------------------------------------

type projectBudgetRecord struct {
	ID         string    `json:"id"`
	ProjectID  string    `json:"projectId"`
	Amount     float64   `json:"amount"`
	Timeframe  string    `json:"timeframe"`
	Thresholds []float64 `json:"thresholds"`
}

func (r *mqlEnv0Project) budget() (*mqlEnv0ProjectBudget, error) {
	var rec *projectBudgetRecord
	err := get(r.MqlRuntime, "/costs/project/"+url.PathEscape(r.Id.Data)+"/budget", nil, &rec)
	if err != nil && !connection.IsNotFound(err) {
		return nil, err
	}
	// A project without a budget answers 404 or an empty body.
	if err != nil || rec == nil || rec.ID == "" {
		r.Budget.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	thresholds := make([]int64, 0, len(rec.Thresholds))
	for _, t := range rec.Thresholds {
		thresholds = append(thresholds, int64(t))
	}
	res, err := CreateResource(r.MqlRuntime, "env0.projectBudget", map[string]*llx.RawData{
		"__id":       llx.StringData(rec.ID),
		"id":         llx.StringData(rec.ID),
		"amount":     llx.FloatData(rec.Amount),
		"timeframe":  llx.StringData(rec.Timeframe),
		"thresholds": llx.ArrayData(intSliceToAny(thresholds), types.Int),
	})
	if err != nil {
		return nil, err
	}
	return res.(*mqlEnv0ProjectBudget), nil
}

func (r *mqlEnv0ProjectBudget) id() (string, error) {
	return r.Id.Data, nil
}

// --- project assignments --------------------------------------------------

type projectCredentialsRecord struct {
	CredentialIDs []string `json:"credentialIds"`
}

func (r *mqlEnv0Project) credentials() ([]any, error) {
	var rec projectCredentialsRecord
	if err := get(r.MqlRuntime, "/credentials/deployment/project/"+url.PathEscape(r.Id.Data), nil, &rec); err != nil {
		return nil, err
	}
	res := []any{}
	for _, id := range rec.CredentialIDs {
		c, err := credentialByID(r.MqlRuntime, id)
		if err != nil {
			return nil, err
		}
		if c != nil {
			res = append(res, c)
		}
	}
	return res, nil
}

func (r *mqlEnv0Project) agent() (*mqlEnv0Agent, error) {
	assignments, err := fetchAgentAssignments(r.MqlRuntime)
	if err != nil {
		return nil, err
	}
	a, err := agentByRef(r.MqlRuntime, assignments.agentFor(r.Id.Data))
	if err != nil {
		return nil, err
	}
	if a == nil {
		r.Agent.State = plugin.StateIsSet | plugin.StateIsNull
	}
	return a, nil
}

func (r *mqlEnv0Project) approvalPolicies() ([]any, error) {
	recs, err := fetchApprovalPolicies(r.MqlRuntime)
	if err != nil {
		return nil, err
	}
	res := []any{}
	for i := range recs {
		if !recs[i].assignedTo(scopeProject, r.Id.Data) {
			continue
		}
		p, err := newEnv0ApprovalPolicy(r.MqlRuntime, &recs[i])
		if err != nil {
			return nil, err
		}
		res = append(res, p)
	}
	return res, nil
}

func (r *mqlEnv0Project) customFlows() ([]any, error) {
	flows, err := fetchCustomFlows(r.MqlRuntime)
	if err != nil {
		return nil, err
	}
	res := []any{}
	for i := range flows {
		if !slices.ContainsFunc(flows[i].Assignments, func(a customFlowAssignment) bool {
			return a.Scope == scopeProject && a.ScopeID == r.Id.Data
		}) {
			continue
		}
		f, err := newEnv0CustomFlow(r.MqlRuntime, &flows[i])
		if err != nil {
			return nil, err
		}
		res = append(res, f)
	}
	return res, nil
}

type notificationAssignmentRecord struct {
	NotificationEndpointID string   `json:"notificationEndpointId"`
	EventNames             []string `json:"eventNames"`
}

type mqlEnv0NotificationProjectAssignmentInternal struct {
	cacheEndpointID string
}

func (r *mqlEnv0Project) notificationAssignments() ([]any, error) {
	var recs []notificationAssignmentRecord
	if err := get(r.MqlRuntime, "/notifications/projects/"+url.PathEscape(r.Id.Data), nil, &recs); err != nil {
		return nil, err
	}
	res := make([]any, 0, len(recs))
	for _, rec := range recs {
		events := rec.EventNames
		if events == nil {
			events = []string{}
		}
		// The endpoint is assigned to a project at most once, so the pair
		// identifies the assignment even when the record carries no ID.
		a, err := CreateResource(r.MqlRuntime, "env0.notificationProjectAssignment", map[string]*llx.RawData{
			"__id":       llx.StringData("notificationProjectAssignment/" + r.Id.Data + "/" + rec.NotificationEndpointID),
			"eventNames": llx.ArrayData(strSliceToAny(events), types.String),
		})
		if err != nil {
			return nil, err
		}
		na := a.(*mqlEnv0NotificationProjectAssignment)
		na.cacheEndpointID = rec.NotificationEndpointID
		res = append(res, na)
	}
	return res, nil
}

func (r *mqlEnv0NotificationProjectAssignment) notification() (*mqlEnv0Notification, error) {
	n, err := notificationByID(r.MqlRuntime, r.cacheEndpointID)
	if err != nil {
		return nil, err
	}
	if n == nil {
		r.Notification.State = plugin.StateIsSet | plugin.StateIsNull
	}
	return n, nil
}
