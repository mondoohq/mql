// Copyright Mondoo, Inc. 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"net/http"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/llx"
	"google.golang.org/api/cloudresourcemanager/v3"
	"google.golang.org/api/compute/v1"
	"google.golang.org/api/iam/v1"
)

func TestParseRegionalInstanceTemplateURL(t *testing.T) {
	project, region, name, ok := parseRegionalInstanceTemplateURL("https://www.googleapis.com/compute/v1/projects/my-project/regions/us-central1/instanceTemplates/gke-pool-1")
	assert.True(t, ok)
	assert.Equal(t, "my-project", project)
	assert.Equal(t, "us-central1", region)
	assert.Equal(t, "gke-pool-1", name)

	_, _, _, ok = parseRegionalInstanceTemplateURL("https://compute.googleapis.com/compute/v1/projects/my-project/regions/us-central1/instanceTemplates/gke-pool-1")
	assert.True(t, ok)

	_, _, _, ok = parseRegionalInstanceTemplateURL("https://www.googleapis.com/compute/v1/projects/my-project/global/instanceTemplates/tmpl-1")
	assert.False(t, ok)
}

// A group built from a regional template (as GKE node pools are) resolves
// that template, which the project's global instanceTemplates list lacks.
func TestInstanceGroupManagerRegionalInstanceTemplate(t *testing.T) {
	env := setupTestEnv(t, []string{cloudresourcemanager.CloudPlatformReadOnlyScope, iam.CloudPlatformScope, compute.CloudPlatformScope})
	env.Mux.HandleFunc("/compute/v1/projects/test-project/regions/us-central1/instanceTemplates/gke-pool-1", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"id":"42","name":"gke-pool-1","selfLink":"https://www.googleapis.com/compute/v1/projects/test-project/regions/us-central1/instanceTemplates/gke-pool-1","region":"us-central1","properties":{"machineType":"e2-medium"}}`))
	})

	res, err := CreateResource(env.Runtime, "gcp.project.computeService.instanceGroupManager", map[string]*llx.RawData{
		"id":        llx.StringData("1"),
		"projectId": llx.StringData(testProjectId),
	})
	require.NoError(t, err)
	igm := res.(*mqlGcpProjectComputeServiceInstanceGroupManager)
	igm.cacheInstanceTemplateUrl = "https://www.googleapis.com/compute/v1/projects/test-project/regions/us-central1/instanceTemplates/gke-pool-1"

	tmpl := igm.GetInstanceTemplate()
	require.NoError(t, tmpl.Error)
	require.NotNil(t, tmpl.Data)
	assert.Equal(t, "gke-pool-1", tmpl.Data.Name.Data)
	assert.Equal(t, "42", tmpl.Data.Id.Data)
}
