// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"encoding/json"
	"testing"

	function "github.com/scaleway/scaleway-sdk-go/api/function/v1beta1"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/llx"
)

// assertNoSentinel fails when any string or list of strings among args
// carries the sentinel planted in a variable's value or hash.
func assertNoSentinel(t *testing.T, args map[string]*llx.RawData) {
	t.Helper()
	for name, v := range args {
		switch x := v.Value.(type) {
		case string:
			assert.NotContains(t, x, "SENTINEL", "field %s carries a variable value", name)
		case []any:
			for _, e := range x {
				if s, ok := e.(string); ok {
					assert.NotContains(t, s, "SENTINEL", "field %s carries a variable value", name)
				}
			}
		}
	}
}

func TestFunctionNamespaceArgs(t *testing.T) {
	// Synthetic: from https://www.scaleway.com/en/developers/api/serverless-functions/#path-namespaces-list-all-your-namespaces
	var resp function.ListNamespacesResponse
	require.NoError(t, json.Unmarshal([]byte(`{"namespaces":[{
		"id":"ns1","name":"api","environment_variables":{"LOG_LEVEL":"SENTINEL","DB_URL":"SENTINEL"},
		"organization_id":"org-1","project_id":"proj-1","status":"ready","registry_namespace_id":"rn1",
		"registry_endpoint":"rg.fr-par.scw.cloud/funcscwapi","description":"Public API",
		"secret_environment_variables":[{"key":"TOKEN","hashed_value":"SENTINEL"}],
		"region":"fr-par","tags":["prod"],"created_at":"2026-01-01T00:00:00Z","updated_at":"2026-01-02T00:00:00Z"
	}],"total_count":1}`), &resp))

	args := functionNamespaceArgs(resp.Namespaces[0])
	assert.Equal(t, []any{"DB_URL", "LOG_LEVEL"}, args["environmentVariableNames"].Value)
	assert.Equal(t, []any{"TOKEN"}, args["secretEnvironmentVariableNames"].Value)
	assert.Equal(t, "ready", args["status"].Value)
	assertNoSentinel(t, args)
}

func TestFunctionArgs(t *testing.T) {
	// Synthetic: from https://www.scaleway.com/en/developers/api/serverless-functions/#path-functions-list-all-your-functions
	var resp function.ListFunctionsResponse
	require.NoError(t, json.Unmarshal([]byte(`{"functions":[
		{"id":"f1","name":"hello","namespace_id":"ns1","status":"ready","environment_variables":{"MODE":"SENTINEL"},
		 "min_scale":0,"max_scale":5,"runtime":"python312","memory_limit":256,"cpu_limit":140,"timeout":"300s",
		 "handler":"handler.handle","privacy":"public","description":"","domain_name":"api-hello.functions.fnc.fr-par.scw.cloud",
		 "secret_environment_variables":[{"key":"API_KEY","hashed_value":"SENTINEL"}],"region":"fr-par",
		 "http_option":"enabled","runtime_message":"","sandbox":"v2","tags":[],"private_network_id":"pn1",
		 "created_at":"2026-01-01T00:00:00Z","updated_at":"2026-01-02T00:00:00Z","ready_at":"2026-01-02T00:00:00Z"},
		{"id":"f2","name":"internal","namespace_id":"ns1","status":"error","privacy":"private","http_option":"redirected",
		 "timeout":null,"ready_at":null,"private_network_id":null,"region":"nl-ams","runtime":"node22","sandbox":"v1"}
	],"total_count":2}`), &resp))

	pub := functionArgs(resp.Functions[0])
	assert.Equal(t, "public", pub["privacy"].Value)
	// http_option "enabled" serves plain HTTP too.
	assert.Equal(t, false, pub["httpsOnly"].Value)
	assert.Equal(t, int64(300), pub["timeoutSeconds"].Value)
	assert.Equal(t, int64(256), pub["memoryLimitMb"].Value)
	assert.Equal(t, int64(140), pub["cpuLimitMvcpu"].Value)
	assert.Equal(t, "python312", pub["runtime"].Value)
	assert.Equal(t, []any{"MODE"}, pub["environmentVariableNames"].Value)
	assert.Equal(t, []any{"API_KEY"}, pub["secretEnvironmentVariableNames"].Value)
	assertNoSentinel(t, pub)

	priv := functionArgs(resp.Functions[1])
	assert.Equal(t, "private", priv["privacy"].Value)
	assert.Equal(t, true, priv["httpsOnly"].Value)
	// Synthetic: absent timeout and never deployed.
	assert.Nil(t, priv["timeoutSeconds"].Value)
	assert.Nil(t, priv["readyAt"].Value)
	assert.Equal(t, []any{}, priv["environmentVariableNames"].Value)
}

func TestFunctionArgsWithoutStatus(t *testing.T) {
	// Synthetic: an answer without a status, which the SDK fills with its
	// placeholder "unknown"; no target showed this.
	var f function.Function
	require.NoError(t, json.Unmarshal([]byte(`{"id":"f3","status":""}`), &f))
	assert.Equal(t, "", functionArgs(&f)["status"].Value)

	var ns function.Namespace
	require.NoError(t, json.Unmarshal([]byte(`{"id":"ns2","status":""}`), &ns))
	assert.Equal(t, "", functionNamespaceArgs(&ns)["status"].Value)
}
