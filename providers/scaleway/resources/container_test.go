// Copyright Mondoo, Inc. 2024, 2027
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"encoding/json"
	"testing"

	container "github.com/scaleway/scaleway-sdk-go/api/container/v1"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestContainerNamespaceArgs(t *testing.T) {
	// Synthetic: from https://www.scaleway.com/en/developers/api/serverless-containers/
	// The v1 API returns secret variables with their values.
	var resp container.ListNamespacesResponse
	require.NoError(t, json.Unmarshal([]byte(`{"namespaces":[{
		"id":"cns1","name":"web","organization_id":"org-1","project_id":"proj-1","description":"Website",
		"status":"ready","environment_variables":{"PORT":"SENTINEL"},
		"secret_environment_variables":{"DB_PASSWORD":"SENTINEL","API_TOKEN":"SENTINEL"},
		"tags":[],"region":"nl-ams"
	}],"total_count":1}`), &resp))

	args := containerNamespaceArgs(resp.Namespaces[0])
	assert.Equal(t, []any{"PORT"}, args["environmentVariableNames"].Value)
	assert.Equal(t, []any{"API_TOKEN", "DB_PASSWORD"}, args["secretEnvironmentVariableNames"].Value)
	assertNoSentinel(t, args)
}

func TestContainerArgs(t *testing.T) {
	// Synthetic: from https://www.scaleway.com/en/developers/api/serverless-containers/
	var resp container.ListContainersResponse
	require.NoError(t, json.Unmarshal([]byte(`{"containers":[
		{"id":"c1","name":"site","namespace_id":"cns1","description":"","status":"ready",
		 "environment_variables":{"MODE":"SENTINEL"},"secret_environment_variables":{"KEY":"SENTINEL"},
		 "min_scale":1,"max_scale":10,"memory_limit_bytes":2147483648,"mvcpu_limit":1000,
		 "local_storage_limit_bytes":1000000000,"timeout":"60s","privacy":"public",
		 "image":"rg.nl-ams.scw.cloud/web/site:1.4","protocol":"http1","port":8080,
		 "https_connections_only":true,"sandbox":"v2","tags":["web"],"private_network_id":null,
		 "public_endpoint":"web-site.functions.fnc.nl-ams.scw.cloud","private_endpoint":null,
		 "default_public_endpoint_enabled":true,"region":"nl-ams"},
		{"id":"c2","name":"worker","namespace_id":"cns1","status":"ready","privacy":"private",
		 "https_connections_only":false,"timeout":null,"private_network_id":"pn1",
		 "private_endpoint":"worker.private.example","default_public_endpoint_enabled":false,"region":"nl-ams"}
	],"total_count":2}`), &resp))

	site := containerArgs(resp.Containers[0])
	assert.Equal(t, "rg.nl-ams.scw.cloud/web/site:1.4", site["image"].Value)
	assert.Equal(t, true, site["httpsOnly"].Value)
	assert.Equal(t, int64(2147483648), site["memoryLimitBytes"].Value)
	assert.Equal(t, int64(1000), site["cpuLimitMvcpu"].Value)
	assert.Equal(t, int64(60), site["timeoutSeconds"].Value)
	assert.Equal(t, int64(8080), site["port"].Value)
	assert.Equal(t, true, site["defaultPublicEndpointEnabled"].Value)
	assert.Nil(t, site["privateEndpoint"].Value)
	assert.Equal(t, []any{"KEY"}, site["secretEnvironmentVariableNames"].Value)
	assertNoSentinel(t, site)

	worker := containerArgs(resp.Containers[1])
	assert.Equal(t, false, worker["httpsOnly"].Value)
	assert.Equal(t, "worker.private.example", worker["privateEndpoint"].Value)
	assert.Equal(t, false, worker["defaultPublicEndpointEnabled"].Value)
	assert.Nil(t, worker["timeoutSeconds"].Value)
}
