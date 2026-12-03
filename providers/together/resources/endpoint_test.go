// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"encoding/json"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	together "github.com/togethercomputer/together-go"
	"go.mondoo.com/mql/llx"
)

func TestEndpointTypeName(t *testing.T) {
	// Synthetic: the documented EndpointType values, plus an unknown one.
	cases := map[string]string{
		"ENDPOINT_TYPE_DEDICATED":  "dedicated",
		"ENDPOINT_TYPE_SERVERLESS": "serverless",
		"ENDPOINT_TYPE_RESERVED":   "reserved",
		"ENDPOINT_TYPE_SPOT":       "spot",
		"":                         "",
	}
	for in, want := range cases {
		assert.Equal(t, want, endpointTypeName(in), in)
	}
}

func TestEndpointArgsDecodeTheV2Endpoint(t *testing.T) {
	// Synthetic: shaped like the documented v2 endpoint; the values are invented.
	var e together.Endpoint
	require.NoError(t, json.Unmarshal([]byte(`{
	  "id": "endpoint-0000",
	  "name": "example-project/example-endpoint",
	  "projectId": "proj-2222222222222222",
	  "endpointType": "ENDPOINT_TYPE_DEDICATED",
	  "visibility": "VISIBILITY_INTERNAL",
	  "createdAt": "2026-10-01T12:00:00Z",
	  "updatedAt": "2026-10-02T12:00:00Z",
	  "deployments": [],
	  "trafficSplit": [],
	  "etag": "e1"
	}`), &e))

	args := endpointArgs(e)
	assert.Equal(t, "endpoint-0000", args["id"].Value)
	assert.Equal(t, "example-project/example-endpoint", args["name"].Value)
	assert.Equal(t, "dedicated", args["type"].Value)
	assert.Equal(t, "VISIBILITY_INTERNAL", args["visibility"].Value)
	assert.Equal(t, time.Date(2026, 10, 2, 12, 0, 0, 0, time.UTC), *args["updatedAt"].Value.(*time.Time))

	for _, deprecated := range []string{"model", "state", "owner"} {
		assert.Nil(t, args[deprecated].Value, "%s has no source in the v2 endpoint and must be null, not empty", deprecated)
	}
}

func decodeDeployment(t *testing.T, body string) together.EndpointDeployment {
	t.Helper()
	var d together.EndpointDeployment
	require.NoError(t, json.Unmarshal([]byte(body), &d))
	return d
}

func TestDeploymentPlacementInlineHipaa(t *testing.T) {
	// Synthetic: an inline placement restricted to HIPAA-attested clusters.
	d := decodeDeployment(t, `{"id": "dep-1", "placement": {"inline": {
	  "compliancePolicy": {"hipaa": true},
	  "constraint": "ENFORCEMENT_REQUIRED",
	  "regions": ["us-east-1", "us-west-2"]
	}}}`)

	p := deploymentPlacementOf(d.Placement)
	require.NotNil(t, p.hipaa)
	assert.True(t, *p.hipaa)
	assert.Nil(t, p.profile)
	assert.Equal(t, []any{"us-east-1", "us-west-2"}, p.regions)
}

func TestDeploymentPlacementInlineWithoutCompliancePolicy(t *testing.T) {
	// Synthetic: the API omits false values, so a missing policy is no restriction.
	d := decodeDeployment(t, `{"id": "dep-1", "placement": {"inline": {"regions": ["eu-central-1"]}}}`)

	p := deploymentPlacementOf(d.Placement)
	require.NotNil(t, p.hipaa)
	assert.False(t, *p.hipaa)
	assert.Equal(t, []any{"eu-central-1"}, p.regions)
}

func TestDeploymentPlacementAbsent(t *testing.T) {
	// Synthetic: a deployment with no placement at all.
	d := decodeDeployment(t, `{"id": "dep-1"}`)

	p := deploymentPlacementOf(d.Placement)
	require.NotNil(t, p.hipaa)
	assert.False(t, *p.hipaa)
	assert.Nil(t, p.profile)
	assert.Empty(t, p.regions)
	assert.NotNil(t, p.regions, "no region restriction is an empty list, not an unknown")
}

func TestDeploymentPlacementProfileLeavesComplianceUnknown(t *testing.T) {
	// Synthetic: a saved placement profile carries its policy outside the deployment.
	d := decodeDeployment(t, `{"id": "dep-1", "placement": {"profile": "pp-0000"}}`)

	p := deploymentPlacementOf(d.Placement)
	assert.Nil(t, p.hipaa, "a profile placement must not read as a measured false")
	require.NotNil(t, p.profile)
	assert.Equal(t, "pp-0000", *p.profile)
	assert.Nil(t, p.regions)
}

func TestEndpointDeploymentArgs(t *testing.T) {
	// Synthetic: shaped like the documented deployment; the values are invented.
	d := decodeDeployment(t, `{
	  "id": "dep-1",
	  "name": "example-project/example-endpoint/blue",
	  "model": "projects/proj-x/models/m-1/revisions/r-1",
	  "status": {"state": "DEPLOYMENT_STATE_READY", "message": "serving", "readyReplicas": 2},
	  "trafficMode": "TRAFFIC_MODE_LIVE",
	  "hardware": "2x_nvidia_h100_80gb_sxm",
	  "desiredReplicas": 3,
	  "inactiveTimeout": 30,
	  "placement": {"profile": "pp-0000"}
	}`)

	args := endpointDeploymentArgs(d)
	assert.Equal(t, "DEPLOYMENT_STATE_READY", args["state"].Value)
	assert.Equal(t, "serving", args["statusMessage"].Value)
	assert.Equal(t, int64(2), args["readyReplicas"].Value)
	assert.Equal(t, int64(3), args["desiredReplicas"].Value)
	assert.Equal(t, int64(30), args["inactiveTimeout"].Value)
	assert.Equal(t, "TRAFFIC_MODE_LIVE", args["trafficMode"].Value)
	assert.Equal(t, "projects/proj-x/models/m-1/revisions/r-1", args["model"].Value)
	assert.Equal(t, "pp-0000", args["placementProfile"].Value)
	assert.Equal(t, llx.NilData, args["placementRegions"])
	assert.Nil(t, args["hipaaRequired"].Value)
}

func TestEndpointDeploymentArgsRuntime(t *testing.T) {
	// Synthetic: a deployment with speculative decoding, a concurrency limit and autoscaling bounds; no live account was checked.
	d := decodeDeployment(t, `{
	  "id": "dep-2",
	  "autoscaling": {"minReplicas": 1, "maxReplicas": 4},
	  "maxConcurrentRequestsPerReplica": "16",
	  "speculator": "projects/proj-x/models/m-draft/revisions/r-2"
	}`)

	args := endpointDeploymentArgs(d)
	assert.Equal(t, int64(1), args["autoscalingMinReplicas"].Value)
	assert.Equal(t, int64(4), args["autoscalingMaxReplicas"].Value)
	assert.Equal(t, int64(16), args["maxConcurrentRequestsPerReplica"].Value)
	assert.Equal(t, "projects/proj-x/models/m-draft/revisions/r-2", args["speculator"].Value)
}

func TestEndpointDeploymentArgsRuntimeAbsent(t *testing.T) {
	// Synthetic: a stopped deployment without speculative decoding or a concurrency limit; no live account was checked.
	args := endpointDeploymentArgs(decodeDeployment(t, `{"id": "dep-3", "autoscaling": {}}`))

	assert.Equal(t, int64(0), args["autoscalingMinReplicas"].Value)
	assert.Equal(t, int64(0), args["autoscalingMaxReplicas"].Value)
	assert.Nil(t, args["maxConcurrentRequestsPerReplica"].Value, "an unset limit leaves the platform default, which is not zero")
	assert.Nil(t, args["speculator"].Value)
}

func TestParseConcurrencyLimit(t *testing.T) {
	// Synthetic: the decimal-string encoding the API documents, plus malformed input; no live account was checked.
	zero := parseConcurrencyLimit("0")
	require.NotNil(t, zero)
	assert.Equal(t, int64(0), *zero, "zero means unlimited and must not read as unset")

	eight := parseConcurrencyLimit(" 8 ")
	require.NotNil(t, eight)
	assert.Equal(t, int64(8), *eight)

	for _, in := range []string{"", "eight", "-1", "1.5"} {
		assert.Nil(t, parseConcurrencyLimit(in), in)
	}
}

func TestEndpointTrafficSplitResolvesDeployments(t *testing.T) {
	// Synthetic: an endpoint splitting traffic between a listed deployment and one the deployment list does not carry; no live account was checked.
	r := newRoutedTogether(t, map[string]string{
		"/v3/whoami": whoamiFixture,
		"/v2/projects/proj-2222222222222222/endpoints": `{"data": [{
		  "id": "endpoint-0000",
		  "name": "example-project/example-endpoint",
		  "projectId": "proj-2222222222222222",
		  "endpointType": "ENDPOINT_TYPE_DEDICATED",
		  "visibility": "VISIBILITY_PRIVATE",
		  "deployments": [],
		  "etag": "e1",
		  "trafficSplit": [
		    {"deploymentId": "dep-blue", "weight": 3},
		    {"deploymentId": "dep-gone", "weight": 0.5}
		  ]
		}]}`,
		"/v2/projects/proj-2222222222222222/endpoints/endpoint-0000/deployments": `{"data": [
		  {"id": "dep-green", "name": "example-project/example-endpoint/green"},
		  {"id": "dep-blue", "name": "example-project/example-endpoint/blue"}
		]}`,
	})

	endpoints, err := r.endpoints()
	require.NoError(t, err)
	require.Len(t, endpoints, 1)
	split, err := endpoints[0].(*mqlTogetherEndpoint).trafficSplit()
	require.NoError(t, err)
	require.Len(t, split, 2)

	blue := split[0].(*mqlTogetherEndpointTrafficSplitEntry)
	assert.Equal(t, 3.0, blue.Weight.Data)
	deployment, err := blue.deployment()
	require.NoError(t, err)
	require.NotNil(t, deployment)
	assert.Equal(t, "example-project/example-endpoint/blue", deployment.Name.Data)

	gone := split[1].(*mqlTogetherEndpointTrafficSplitEntry)
	assert.Equal(t, 0.5, gone.Weight.Data)
	deployment, err = gone.deployment()
	require.NoError(t, err)
	assert.Nil(t, deployment)
	assertNull(t, gone.Deployment, "deployment")
}

// analyticsEndpointRoutes serves one endpoint of the whoami fixture's project
// together with the given analytics body.
func analyticsEndpointRoutes(analytics string) map[string]string {
	return map[string]string{
		"/v3/whoami": whoamiFixture,
		"/v2/projects/proj-2222222222222222/endpoints": `{"data": [{
		  "id": "endpoint-0000", "name": "example-project/example-endpoint",
		  "projectId": "proj-2222222222222222", "endpointType": "ENDPOINT_TYPE_DEDICATED",
		  "visibility": "VISIBILITY_PRIVATE", "deployments": [], "etag": "e1", "trafficSplit": []
		}]}`,
		"/v2/projects/proj-2222222222222222/endpoints/endpoint-0000/analytics": analytics,
	}
}

func TestEndpointAnalytics(t *testing.T) {
	// Synthetic: shaped like the documented analytics response; values invented.
	r := newRoutedTogether(t, analyticsEndpointRoutes(`{
	  "endpointId": "endpoint-0000",
	  "timeRange": {"startTime": "2026-12-02T00:00:00Z", "endTime": "2026-12-03T00:00:00Z"},
	  "metrics": {
	    "endpointId": "endpoint-0000",
	    "requestMetrics": {"totalRequests": "1200", "successfulRequests": "1188", "failedRequests": "12",
	      "requestsPerSecond": 0.0139, "requestsByStatusCode": {"200": "1188", "500": "12"}},
	    "errorMetrics": {"errorRate": 1.0, "errorsByType": {"500": "12"}},
	    "tokenMetrics": {"totalInputTokens": "900000", "totalOutputTokens": "300000", "avgInputTokens": 750, "avgOutputTokens": 250},
	    "resourceUtilization": {"gpuUtilization": 42.5, "gpuMemoryUtilization": 88.0}
	  }
	}`))

	endpoints, err := r.endpoints()
	require.NoError(t, err)
	require.Len(t, endpoints, 1)
	a, err := endpoints[0].(*mqlTogetherEndpoint).analytics()
	require.NoError(t, err)
	require.NotNil(t, a)

	assert.Equal(t, time.Date(2026, 12, 2, 0, 0, 0, 0, time.UTC), *a.StartTime.Data)
	assert.Equal(t, time.Date(2026, 12, 3, 0, 0, 0, 0, time.UTC), *a.EndTime.Data)
	assert.Equal(t, int64(1200), a.TotalRequests.Data)
	assert.Equal(t, int64(1188), a.SuccessfulRequests.Data)
	assert.Equal(t, int64(12), a.FailedRequests.Data)
	assert.Equal(t, 0.0139, a.RequestsPerSecond.Data)
	assert.Equal(t, 1.0, a.ErrorRate.Data)
	assert.Equal(t, int64(900000), a.TotalInputTokens.Data)
	assert.Equal(t, int64(300000), a.TotalOutputTokens.Data)
	assert.Equal(t, 42.5, a.GpuUtilization.Data)
	assert.Equal(t, 88.0, a.GpuMemoryUtilization.Data)
}

func TestEndpointAnalyticsAbsentMetricsAreNull(t *testing.T) {
	// Synthetic: an endpoint that has served nothing; the API leaves metrics out.
	r := newRoutedTogether(t, analyticsEndpointRoutes(`{"endpointId": "endpoint-0000", "metrics": {"requestMetrics": {"totalRequests": "0"}}}`))

	endpoints, err := r.endpoints()
	require.NoError(t, err)
	a, err := endpoints[0].(*mqlTogetherEndpoint).analytics()
	require.NoError(t, err)
	require.NotNil(t, a)

	assert.Equal(t, int64(0), a.TotalRequests.Data, "a reported zero is a measured zero")
	assertNull(t, a.FailedRequests, "failedRequests")
	assertNull(t, a.ErrorRate, "errorRate")
	assertNull(t, a.GpuUtilization, "gpuUtilization")
	assertNull(t, a.StartTime, "startTime")
}

func TestParseCount(t *testing.T) {
	// Synthetic: the API serializes int64 counts as decimal strings.
	n := parseCount("1200")
	require.NotNil(t, n)
	assert.Equal(t, int64(1200), *n)
	zero := parseCount("0")
	require.NotNil(t, zero)
	assert.Equal(t, int64(0), *zero)
	for _, bad := range []string{"", " ", "-1", "1.5", "many"} {
		assert.Nil(t, parseCount(bad), bad)
	}
}
