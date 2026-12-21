// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"errors"
	"net/http"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"google.golang.org/api/cloudresourcemanager/v3"
	"google.golang.org/api/compute/v1"
	"google.golang.org/api/iam/v1"
)

const regionalTemplateURL = "https://www.googleapis.com/compute/v1/projects/test-project/regions/us-central1/instanceTemplates/gke-pool-1"

// igmWithTemplate builds an instance group manager whose template URL is the
// regional template above, served with the given status and body.
func igmWithTemplate(t *testing.T, status int, body string) *mqlGcpProjectComputeServiceInstanceGroupManager {
	t.Helper()
	env := setupTestEnv(t, []string{cloudresourcemanager.CloudPlatformReadOnlyScope, iam.CloudPlatformScope, compute.CloudPlatformScope})
	env.Mux.HandleFunc("/compute/v1/projects/test-project/regions/us-central1/instanceTemplates/gke-pool-1", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		_, _ = w.Write([]byte(body))
	})
	res, err := CreateResource(env.Runtime, "gcp.project.computeService.instanceGroupManager", map[string]*llx.RawData{
		"id":        llx.StringData("1"),
		"projectId": llx.StringData(testProjectId),
	})
	require.NoError(t, err)
	igm := res.(*mqlGcpProjectComputeServiceInstanceGroupManager)
	igm.cacheInstanceTemplateUrl = regionalTemplateURL
	return igm
}

// A group built from a regional template (as GKE node pools are) resolves
// that template, which the project's global instanceTemplates list lacks.
// Synthetic: shaped like a regionInstanceTemplates.get answer; ids invented.
func TestInstanceGroupManagerRegionalInstanceTemplate(t *testing.T) {
	t.Cleanup(func() { plugin.ReadFeatures([]byte(mql.Features{byte(mql.ResourceContext)})) })

	t.Run("readable", func(t *testing.T) {
		igm := igmWithTemplate(t, http.StatusOK, `{"id":"42","name":"gke-pool-1","selfLink":"`+regionalTemplateURL+`","region":"us-central1","properties":{"machineType":"e2-medium"}}`)
		tmpl := igm.GetInstanceTemplate()
		require.NoError(t, tmpl.Error)
		require.NotNil(t, tmpl.Data)
		assert.Equal(t, "gke-pool-1", tmpl.Data.Name.Data)
		assert.Equal(t, "42", tmpl.Data.Id.Data)
	})

	denied := `{"error":{"code":403,"message":"Required 'compute.instanceTemplates.get' permission","status":"PERMISSION_DENIED"}}`
	t.Run("refused without structured errors", func(t *testing.T) {
		plugin.ReadFeatures([]byte(mql.Features{byte(mql.ResourceContext)}))
		tmpl := igmWithTemplate(t, http.StatusForbidden, denied).GetInstanceTemplate()
		require.NoError(t, tmpl.Error)
		assert.True(t, tmpl.IsNull())
	})

	t.Run("refused with structured errors", func(t *testing.T) {
		plugin.ReadFeatures([]byte(mql.Features{byte(mql.StructuredErrors)}))
		tmpl := igmWithTemplate(t, http.StatusForbidden, denied).GetInstanceTemplate()
		require.Error(t, tmpl.Error)
		assert.True(t, errors.Is(tmpl.Error, llx.ErrForbidden))
	})

	// A template that no longer exists is a broken reference, not a null.
	t.Run("deleted template", func(t *testing.T) {
		plugin.ReadFeatures([]byte(mql.Features{byte(mql.ResourceContext)}))
		tmpl := igmWithTemplate(t, http.StatusNotFound, `{"error":{"code":404,"message":"not found","status":"NOT_FOUND"}}`).GetInstanceTemplate()
		require.Error(t, tmpl.Error)
	})
}
