// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"testing"
	"time"

	"github.com/databricks/databricks-sdk-go/service/apps"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestAppResourceKind(t *testing.T) {
	tests := []struct {
		name       string
		binding    apps.AppResource
		kind       string
		permission string
	}{
		{
			// Synthetic: a secret binding, the kind keyed by the API's resource key.
			name:       "secret",
			binding:    apps.AppResource{Name: "api-key", Secret: &apps.AppResourceSecret{Scope: "s", Key: "k", Permission: "READ"}},
			kind:       "secret",
			permission: "READ",
		},
		{
			// Synthetic: a SQL warehouse binding.
			name:       "sql warehouse",
			binding:    apps.AppResource{Name: "wh", SqlWarehouse: &apps.AppResourceSqlWarehouse{Id: "abc", Permission: "CAN_USE"}},
			kind:       "sql_warehouse",
			permission: "CAN_USE",
		},
		{
			// Synthetic: a serving endpoint binding.
			name:       "serving endpoint",
			binding:    apps.AppResource{Name: "llm", ServingEndpoint: &apps.AppResourceServingEndpoint{Name: "e", Permission: "CAN_QUERY"}},
			kind:       "serving_endpoint",
			permission: "CAN_QUERY",
		},
		{
			// Synthetic: a job binding.
			name:       "job",
			binding:    apps.AppResource{Name: "etl", Job: &apps.AppResourceJob{Id: "42", Permission: "CAN_MANAGE_RUN"}},
			kind:       "job",
			permission: "CAN_MANAGE_RUN",
		},
		{
			// Synthetic: a binding to another app.
			name:       "app",
			binding:    apps.AppResource{Name: "backend", App: &apps.AppResourceApp{Name: "other", Permission: "CAN_USE"}},
			kind:       "app",
			permission: "CAN_USE",
		},
		{
			// Synthetic: a Unity Catalog securable binding, a kind with no typed field.
			name:       "uc securable",
			binding:    apps.AppResource{Name: "vol", UcSecurable: &apps.AppResourceUcSecurable{SecurableFullName: "c.s.v", Permission: "READ_VOLUME"}},
			kind:       "uc_securable",
			permission: "READ_VOLUME",
		},
		{
			// Synthetic: a binding whose kind this provider does not know.
			name:    "unknown kind",
			binding: apps.AppResource{Name: "future"},
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			kind, permission := appResourceKind(tc.binding)
			assert.Equal(t, tc.kind, kind)
			assert.Equal(t, tc.permission, permission)
		})
	}
}

func TestAppBindings(t *testing.T) {
	own := []apps.AppResource{{Name: "own"}}
	effective := []apps.AppResource{{Name: "own"}, {Name: "from-space"}}

	// Synthetic: an app outside a space has no effective list, so its own bindings are the answer.
	assert.Equal(t, own, appBindings(apps.App{Resources: own}))
	// Synthetic: an app in a space also holds what the space grants.
	assert.Equal(t, effective, appBindings(apps.App{Resources: own, EffectiveResources: effective}))
	// Synthetic: an app bound to nothing.
	assert.Empty(t, appBindings(apps.App{}))
}

func TestAppFields(t *testing.T) {
	// Synthetic: an app with no compute or application status block yet.
	bare := appFields(apps.App{Name: "new-app"})
	assert.Equal(t, "databricks.app/new-app", bare["__id"].Value)
	assert.Equal(t, "", bare["computeState"].Value)
	assert.Equal(t, "", bare["appState"].Value)
	assert.Nil(t, bare["createTime"].Value)

	// Synthetic: a running app, timestamps in the ISO 8601 form the API returns.
	full := appFields(apps.App{
		Name:          "dash",
		CreateTime:    "2026-11-02T10:15:30.123Z",
		ComputeStatus: &apps.ComputeStatus{State: apps.ComputeStateActive, Message: "ready"},
		AppStatus:     &apps.ApplicationStatus{State: apps.ApplicationStateCrashed, Message: "exit 1"},
	})
	assert.Equal(t, "ACTIVE", full["computeState"].Value)
	assert.Equal(t, "ready", full["computeStatusMessage"].Value)
	assert.Equal(t, "CRASHED", full["appState"].Value)
	assert.Equal(t, "exit 1", full["appStatusMessage"].Value)
	created, ok := full["createTime"].Value.(*time.Time)
	require.True(t, ok)
	assert.Equal(t, time.Date(2026, 11, 2, 10, 15, 30, 123000000, time.UTC), created.UTC())
}

func TestAppDeploymentFields(t *testing.T) {
	// Synthetic: a deployment with no status block and no recorded scan result.
	bare := appDeploymentFields("dash", &apps.AppDeployment{DeploymentId: "d1"})
	assert.Equal(t, "databricks.app/dash/deployment/d1", bare["__id"].Value)
	assert.Equal(t, "", bare["state"].Value)
	assert.Equal(t, "", bare["scanStatus"].Value)
	assert.Equal(t, int64(0), bare["scanOmittedFindingsCount"].Value)

	// Synthetic: a scanned deployment that hit the findings cap.
	full := appDeploymentFields("dash", &apps.AppDeployment{
		DeploymentId:                 "d2",
		Status:                       &apps.AppDeploymentStatus{State: apps.AppDeploymentStateSucceeded, Message: "done"},
		ScanStatus:                   apps.AppDeploymentScanStatusAppDeploymentScanStatusFindings,
		ScanOmittedFindingsCount:     12,
		ScanOmittedCountIsLowerBound: true,
	})
	assert.Equal(t, "SUCCEEDED", full["state"].Value)
	assert.Equal(t, "done", full["statusMessage"].Value)
	assert.Equal(t, "APP_DEPLOYMENT_SCAN_STATUS_FINDINGS", full["scanStatus"].Value)
	assert.Equal(t, int64(12), full["scanOmittedFindingsCount"].Value)
	assert.Equal(t, true, full["scanOmittedCountIsLowerBound"].Value)
}

func TestAppDeploymentParent(t *testing.T) {
	// Synthetic: the parent format the scan findings API documents.
	assert.Equal(t, "apps/dash/deployments/d1", appDeploymentParent("dash", "d1"))
}

func TestScanFindingFields(t *testing.T) {
	parent := appDeploymentParent("dash", "d1")

	// Synthetic: the API's resource name is the id.
	named := scanFindingFields(parent, apps.AppDeploymentScanFinding{
		Name:      "apps/dash/deployments/d1/scanFindings/f1",
		FindingId: "f1",
		Severity:  apps.ScanFindingSeverityScanFindingSeverityError,
		Line:      17,
	})
	assert.Equal(t, "databricks.app.deployment.scanFinding/apps/dash/deployments/d1/scanFindings/f1", named["__id"].Value)
	assert.Equal(t, "SCAN_FINDING_SEVERITY_ERROR", named["severity"].Value)
	assert.Equal(t, int64(17), named["line"].Value)

	// Synthetic: a finding without a resource name still gets a distinct id per finding.
	a := scanFindingFields(parent, apps.AppDeploymentScanFinding{FindingId: "fa"})
	b := scanFindingFields(parent, apps.AppDeploymentScanFinding{FindingId: "fb"})
	assert.Equal(t, "databricks.app.deployment.scanFinding/apps/dash/deployments/d1/scanFindings/fa", a["__id"].Value)
	assert.NotEqual(t, a["__id"].Value, b["__id"].Value)
}
