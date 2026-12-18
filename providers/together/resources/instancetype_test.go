// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"encoding/json"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	together "github.com/togethercomputer/together-go"
)

const instanceTypesFixture = `{"object": "list", "data": [
  {"id": "1x_nvidia_h100_80gb_sxm", "name": "1x H100 80GB SXM", "description": "One H100 SXM GPU",
   "gpuType": "H100", "gpuCount": 1, "gpuMemoryGib": 80, "priceCentsPerHour": 399,
   "regions": [
     {"name": "us-central-1", "headroom": {"relation": "RELATION_GTE", "value": 4},
      "compliance": [{"policy": {}, "headroom": {"relation": "RELATION_EQ", "value": 4}},
                     {"policy": {"hipaa": true}, "headroom": {"relation": "RELATION_EQ", "value": 1}}]},
     {"name": "eu-west-1", "compliance": [{"policy": {}, "headroom": {"relation": "RELATION_EQ", "value": 2}}]}
   ]},
  {"id": "8x_nvidia_b200_sxm", "name": "8x B200 SXM", "description": "Eight B200 SXM GPUs",
   "gpuType": "B200", "gpuCount": 8, "gpuMemoryGib": 192, "priceCentsPerHour": 4800, "regions": []}
]}`

func TestInstanceTypeArgs(t *testing.T) {
	// Synthetic: shaped like the documented inference instance type list; values invented.
	var resp together.EndpointHardwareListResponse
	require.NoError(t, json.Unmarshal([]byte(instanceTypesFixture), &resp))
	require.Len(t, resp.Data, 2)

	args := instanceTypeArgs(resp.Data[0])
	assert.Equal(t, "1x_nvidia_h100_80gb_sxm", args["id"].Value)
	assert.Equal(t, "1x H100 80GB SXM", args["name"].Value)
	assert.Equal(t, "H100", args["gpuType"].Value)
	assert.Equal(t, int64(1), args["gpuCount"].Value)
	assert.Equal(t, int64(80), args["gpuMemoryGib"].Value)
	assert.Equal(t, int64(399), args["priceCentsPerHour"].Value)
	assert.Equal(t, []any{"us-central-1", "eu-west-1"}, args["regions"].Value)
	assert.Equal(t, []any{"us-central-1"}, args["hipaaRegions"].Value,
		"only a region with a HIPAA compliance entry counts")

	empty := instanceTypeArgs(resp.Data[1])
	assert.Equal(t, []any{}, empty["regions"].Value)
	assert.Equal(t, []any{}, empty["hipaaRegions"].Value)
}

func TestDeploymentInstanceTypeResolvesThroughTheList(t *testing.T) {
	// Synthetic: one deployment on listed hardware and one on hardware no
	// longer offered; no live account was checked.
	routes := analyticsEndpointRoutes(`{}`)
	routes["/v2/public/inference-instance-types"] = instanceTypesFixture
	routes["/v2/projects/proj-2222222222222222/endpoints/endpoint-0000/deployments"] = `{"data": [
	  {"id": "dep-a", "name": "example-project/example-endpoint/a", "hardware": "8x_nvidia_b200_sxm"},
	  {"id": "dep-b", "name": "example-project/example-endpoint/b", "hardware": "1x_retired_gpu"}
	]}`
	r := newRoutedTogether(t, routes)

	endpoints, err := r.endpoints()
	require.NoError(t, err)
	require.Len(t, endpoints, 1)
	deployments, err := endpoints[0].(*mqlTogetherEndpoint).deployments()
	require.NoError(t, err)
	require.Len(t, deployments, 2)

	a := deployments[0].(*mqlTogetherEndpointDeployment)
	it, err := a.instanceType()
	require.NoError(t, err)
	require.NotNil(t, it)
	assert.Equal(t, int64(4800), it.PriceCentsPerHour.Data)

	b := deployments[1].(*mqlTogetherEndpointDeployment)
	it, err = b.instanceType()
	require.NoError(t, err)
	assert.Nil(t, it)
	assertNull(t, b.InstanceType, "instanceType")
}
