// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"context"

	together "github.com/togethercomputer/together-go"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
)

func (r *mqlTogether) projects() ([]any, error) {
	client := togetherConn(r.MqlRuntime).Client()

	projects, err := collectPages(client.Projects.List(context.Background(), together.ProjectListParams{}))
	if err != nil {
		return nil, classifyRefusal(err)
	}

	res := make([]any, 0, len(projects))
	for _, p := range projects {
		mqlProject, err := CreateResource(r.MqlRuntime, "together.project", map[string]*llx.RawData{
			"__id":             llx.StringData(p.ID),
			"id":               llx.StringData(p.ID),
			"name":             llx.StringData(p.Name),
			"slug":             llx.StringData(p.Slug),
			"organizationId":   llx.StringData(p.OrganizationID),
			"organizationName": llx.StringData(p.OrganizationName),
		})
		if err != nil {
			return nil, err
		}
		res = append(res, mqlProject)
	}
	return res, nil
}

func (r *mqlTogetherProject) id() (string, error) {
	return r.Id.Data, nil
}

// mqlTogetherProjectModelInternal keeps what the model's accessors resolve:
// the project that owns it, the model it derives from, and the project whose
// model list it came out of, which baseModel searches.
type mqlTogetherProjectModelInternal struct {
	cacheProjectID   string
	cacheBaseModelID string
	cacheListedIn    *mqlTogetherProject
}

func (r *mqlTogetherProject) models() ([]any, error) {
	client := togetherConn(r.MqlRuntime).Client()

	models, err := collectPages(client.Models.List(context.Background(), together.ModelListParams{
		ProjectID: together.Opt(r.Id.Data),
	}))
	if err != nil {
		return nil, classifyRefusal(err)
	}

	res := make([]any, 0, len(models))
	for _, m := range models {
		obj, err := CreateResource(r.MqlRuntime, "together.project.model", projectModelArgs(m))
		if err != nil {
			return nil, err
		}
		model := obj.(*mqlTogetherProjectModel)
		model.cacheProjectID = m.ProjectID
		model.cacheBaseModelID = m.BaseModelID
		model.cacheListedIn = r
		res = append(res, model)
	}
	return res, nil
}

// projectModelArgs maps a registered model onto together.project.model.
// Weight metadata the model does not report is null.
func projectModelArgs(m together.Model) map[string]*llx.RawData {
	w := m.Weights
	return map[string]*llx.RawData{
		"__id":           llx.StringData(m.ID),
		"id":             llx.StringData(m.ID),
		"name":           llx.StringData(m.Name),
		"description":    llx.StringData(m.Description),
		"visibility":     llx.StringData(string(m.Visibility)),
		"weightsType":    llx.StringDataPtr(nonEmpty(string(w.Type))),
		"architecture":   llx.StringDataPtr(nonEmpty(w.Architecture)),
		"contextLength":  llx.IntDataPtr(parseContextLength(w.ContextLength)),
		"parameterCount": llx.IntDataPtr(parseCount(w.Parameters.Total)),
	}
}

func (r *mqlTogetherProjectModel) id() (string, error) {
	return r.Id.Data, nil
}

func (r *mqlTogetherProjectModel) project() (*mqlTogetherProject, error) {
	p, err := listedProject(r.MqlRuntime, r.cacheProjectID)
	if err != nil {
		return nil, err
	}
	if p == nil {
		r.Project.State = plugin.StateIsSet | plugin.StateIsNull
	}
	return p, nil
}

func (r *mqlTogetherProjectModel) baseModel() (*mqlTogetherProjectModel, error) {
	if r.cacheBaseModelID != "" && r.cacheBaseModelID != r.Id.Data && r.cacheListedIn != nil {
		models := r.cacheListedIn.GetModels()
		if models.Error != nil {
			return nil, models.Error
		}
		for _, raw := range models.Data {
			if m, ok := raw.(*mqlTogetherProjectModel); ok && m.Id.Data == r.cacheBaseModelID {
				return m, nil
			}
		}
	}
	r.BaseModel.State = plugin.StateIsSet | plugin.StateIsNull
	return nil, nil
}
