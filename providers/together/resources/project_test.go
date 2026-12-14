// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestProjectModels(t *testing.T) {
	// Synthetic: shaped like the documented project model list; a LoRA adapter
	// derived from a registered model, a model derived from a catalog model,
	// and one shared from another project. No live account was checked.
	r := newRoutedTogether(t, map[string]string{
		"/v1/projects": `{"data": [
		  {"id": "proj-1", "name": "Main", "slug": "main", "organizationId": "org-1", "organizationName": "Example"}
		]}`,
		"/v2/projects/proj-1/models": `{"data": [
		  {"id": "ml-base", "name": "main/base-8b", "organizationId": "org-1", "projectId": "proj-1",
		   "visibility": "VISIBILITY_PRIVATE", "baseModelId": "sm-catalog",
		   "weights": {"type": "WEIGHTS_TYPE_DEFAULT", "architecture": "LlamaForCausalLM",
		     "contextLength": "131072", "parameters": {"total": "8030261248", "byDtype": []}}},
		  {"id": "ml-adapter", "name": "main/base-8b-lora", "organizationId": "org-1", "projectId": "proj-1",
		   "visibility": "VISIBILITY_INTERNAL", "baseModelId": "ml-base", "description": "Support adapter",
		   "weights": {"type": "WEIGHTS_TYPE_ADAPTER"}},
		  {"id": "ml-shared", "name": "other/shared", "organizationId": "org-1", "projectId": "proj-other",
		   "visibility": "VISIBILITY_INTERNAL", "weights": {}}
		]}`,
	})

	projects, err := r.projects()
	require.NoError(t, err)
	require.Len(t, projects, 1)
	models, err := projects[0].(*mqlTogetherProject).models()
	require.NoError(t, err)
	require.Len(t, models, 3)

	base := models[0].(*mqlTogetherProjectModel)
	assert.Equal(t, "main/base-8b", base.Name.Data)
	assert.Equal(t, "VISIBILITY_PRIVATE", base.Visibility.Data)
	assert.Equal(t, "WEIGHTS_TYPE_DEFAULT", base.WeightsType.Data)
	assert.Equal(t, "LlamaForCausalLM", base.Architecture.Data)
	assert.Equal(t, int64(131072), base.ContextLength.Data)
	assert.Equal(t, int64(8030261248), base.ParameterCount.Data)
	noBase, err := base.baseModel()
	require.NoError(t, err)
	assert.Nil(t, noBase, "a catalog base is not a registered model")
	assertNull(t, base.BaseModel, "baseModel")
	owner, err := base.project()
	require.NoError(t, err)
	require.NotNil(t, owner)
	assert.Equal(t, "main", owner.Slug.Data)

	adapter := models[1].(*mqlTogetherProjectModel)
	assert.Equal(t, "WEIGHTS_TYPE_ADAPTER", adapter.WeightsType.Data)
	assert.Equal(t, "Support adapter", adapter.Description.Data)
	assertNull(t, adapter.Architecture, "architecture")
	assertNull(t, adapter.ParameterCount, "parameterCount")
	parent, err := adapter.baseModel()
	require.NoError(t, err)
	require.NotNil(t, parent)
	assert.Equal(t, "ml-base", parent.Id.Data)

	shared := models[2].(*mqlTogetherProjectModel)
	assertNull(t, shared.WeightsType, "weightsType")
	other, err := shared.project()
	require.NoError(t, err)
	assert.Nil(t, other, "the sharing project is not among the listed projects")
	assertNull(t, shared.Project, "project")
}
