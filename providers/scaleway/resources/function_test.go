// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"encoding/json"
	"errors"
	"testing"
	"time"

	function "github.com/scaleway/scaleway-sdk-go/api/function/v1beta1"
	"github.com/scaleway/scaleway-sdk-go/scw"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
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

// Synthetic: shaped after https://www.scaleway.com/en/developers/api/serverless-functions/#path-functions-list-function-runtimes
// The last entry has no status, which no target showed.
const functionRuntimesJSON = `{"runtimes":[
	{"name":"node14","language":"Node","version":"14","status":"end_of_life","status_message":"Node 14 is no longer available"},
	{"name":"python39","language":"Python","version":"3.9","status":"end_of_support","status_message":"Security updates have stopped"},
	{"name":"python312","language":"Python","version":"3.12","status":"available","status_message":""},
	{"name":"go199","language":"Go","version":"1.99","status_message":"Coming soon"}
],"total_count":4}`

func testFunctionRuntimes(t *testing.T) []*function.Runtime {
	t.Helper()
	var resp function.ListFunctionRuntimesResponse
	require.NoError(t, json.Unmarshal([]byte(functionRuntimesJSON), &resp))
	return resp.Runtimes
}

func TestFindRuntime(t *testing.T) {
	// Synthetic: lookups into the catalog above.
	runtimes := testFunctionRuntimes(t)

	rt := findRuntime(runtimes, "python39")
	require.NotNil(t, rt)
	assert.Equal(t, function.RuntimeStatusEndOfSupport, rt.Status)

	rt = findRuntime(runtimes, "Node14")
	require.NotNil(t, rt, "the runtime name is matched without regard to case")
	assert.Equal(t, "14", rt.Version)

	assert.Nil(t, findRuntime(runtimes, "python3"), "a prefix of a listed runtime is not that runtime")
	assert.Nil(t, findRuntime(runtimes, "rust185"))
	assert.Nil(t, findRuntime(runtimes, ""))
	assert.Nil(t, findRuntime([]*function.Runtime{nil}, "node14"))
}

// testFunction creates a function resource with the given runtime.
func testFunction(t *testing.T, runtime *plugin.Runtime, id, region, runtimeName string) *mqlScalewayFunction {
	t.Helper()
	res, err := CreateResource(runtime, "scaleway.function", map[string]*llx.RawData{
		"__id":    llx.StringData("scaleway.function/" + id),
		"id":      llx.StringData(id),
		"region":  llx.StringData(region),
		"runtime": llx.StringData(runtimeName),
	})
	require.NoError(t, err)
	return res.(*mqlScalewayFunction)
}

func TestFunctionRuntimeSupport(t *testing.T) {
	// Synthetic: functions on a retired runtime, a current one, one the
	// catalog lists without a status, and one it does not list.
	runtime := testRuntime()
	rt, err := root(runtime)
	require.NoError(t, err)
	_, err = rt.functionRuntimeCatalog.get(scw.Region("fr-par"), func() ([]*function.Runtime, error) { return testFunctionRuntimes(t), nil })
	require.NoError(t, err)

	retired := testFunction(t, runtime, "f-old", "fr-par", "node14")
	status, err := retired.runtimeStatus()
	require.NoError(t, err)
	assert.Equal(t, "end_of_life", status)
	msg, err := retired.runtimeStatusMessage()
	require.NoError(t, err)
	assert.Equal(t, "Node 14 is no longer available", msg)
	eol, err := retired.runtimeEndOfLife()
	require.NoError(t, err)
	assert.True(t, eol)

	// End of support is not end of life.
	unsupported := testFunction(t, runtime, "f-aging", "fr-par", "python39")
	eol, err = unsupported.runtimeEndOfLife()
	require.NoError(t, err)
	assert.False(t, eol)
	assert.Zero(t, unsupported.RuntimeEndOfLife.State&plugin.StateIsNull, "a listed runtime gives a measured false")

	current := testFunction(t, runtime, "f-new", "fr-par", "python312")
	status, err = current.runtimeStatus()
	require.NoError(t, err)
	assert.Equal(t, "available", status)
	eol, err = current.runtimeEndOfLife()
	require.NoError(t, err)
	assert.False(t, eol)
	assert.Zero(t, current.RuntimeEndOfLife.State&plugin.StateIsNull)
	msg, err = current.runtimeStatusMessage()
	require.NoError(t, err)
	assert.Equal(t, "", msg)
	assert.Zero(t, current.RuntimeStatusMessage.State&plugin.StateIsNull, "a listed runtime without a message has an empty one")

	noStatus := testFunction(t, runtime, "f-nostatus", "fr-par", "go199")
	_, err = noStatus.runtimeStatus()
	require.NoError(t, err)
	assert.NotZero(t, noStatus.RuntimeStatus.State&plugin.StateIsNull, "a runtime without a status has an unknown status")
	_, err = noStatus.runtimeEndOfLife()
	require.NoError(t, err)
	assert.NotZero(t, noStatus.RuntimeEndOfLife.State&plugin.StateIsNull, "a runtime without a status is not known to be supported")
	msg, err = noStatus.runtimeStatusMessage()
	require.NoError(t, err)
	assert.Equal(t, "Coming soon", msg)

	unlisted := testFunction(t, runtime, "f-unlisted", "fr-par", "rust185")
	_, err = unlisted.runtimeStatus()
	require.NoError(t, err)
	assert.NotZero(t, unlisted.RuntimeStatus.State&plugin.StateIsNull)
	_, err = unlisted.runtimeStatusMessage()
	require.NoError(t, err)
	assert.NotZero(t, unlisted.RuntimeStatusMessage.State&plugin.StateIsNull)
	_, err = unlisted.runtimeEndOfLife()
	require.NoError(t, err)
	assert.NotZero(t, unlisted.RuntimeEndOfLife.State&plugin.StateIsNull, "an unlisted runtime is not known to be supported")
}

func TestFunctionRuntimeSupportRefused(t *testing.T) {
	// Synthetic: the key may not read the catalog of the function's region.
	// Every field answers with the refusal, never with a value.
	runtime := testRuntime()
	rt, err := root(runtime)
	require.NoError(t, err)
	_, err = rt.functionRuntimeCatalog.get(scw.Region("nl-ams"), func() ([]*function.Runtime, error) {
		return nil, llx.Forbidden(errors.New("denied"))
	})
	require.ErrorIs(t, err, llx.ErrForbidden)

	f := testFunction(t, runtime, "f-denied", "nl-ams", "node14")
	_, err = f.runtimeStatus()
	assert.ErrorIs(t, err, llx.ErrForbidden)
	_, err = f.runtimeStatusMessage()
	assert.ErrorIs(t, err, llx.ErrForbidden)
	_, err = f.runtimeEndOfLife()
	assert.ErrorIs(t, err, llx.ErrForbidden)
}

func TestFunctionTokenArgs(t *testing.T) {
	// Synthetic: shaped after https://www.scaleway.com/en/developers/api/serverless-functions/#path-tokens-list-all-tokens
	// The token value and public key carry a sentinel that must not surface.
	var resp function.ListTokensResponse
	require.NoError(t, json.Unmarshal([]byte(`{"tokens":[
		{"id":"t1","token":"SENTINEL","function_id":"f1","public_key":"SENTINEL","status":"ready",
		 "description":"ci deploy","expires_at":"2027-01-01T00:00:00Z"},
		{"id":"t2","token":"SENTINEL","namespace_id":"ns1","status":"","description":null,"expires_at":null}
	],"total_count":2}`), &resp))

	expiring := functionTokenArgs(resp.Tokens[0])
	assert.Equal(t, "scaleway.functionToken/t1", expiring["__id"].Value)
	assert.Equal(t, "ci deploy", expiring["description"].Value)
	assert.Equal(t, "ready", expiring["status"].Value)
	expiresAt, ok := expiring["expiresAt"].Value.(*time.Time)
	require.True(t, ok)
	assert.Equal(t, time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC), expiresAt.UTC())
	assert.Equal(t, false, expiring["neverExpires"].Value)
	assertNoSentinel(t, expiring)

	// Synthetic: a token without expiry, description or status.
	lasting := functionTokenArgs(resp.Tokens[1])
	assert.Nil(t, lasting["expiresAt"].Value)
	assert.Equal(t, true, lasting["neverExpires"].Value)
	assert.Equal(t, "", lasting["description"].Value)
	assert.Equal(t, "", lasting["status"].Value)
	assertNoSentinel(t, lasting)
}

// testFunctionToken creates a token resource issued for a function or a
// namespace.
func testFunctionToken(t *testing.T, runtime *plugin.Runtime, id, functionID, namespaceID string) *mqlScalewayFunctionToken {
	t.Helper()
	res, err := CreateResource(runtime, "scaleway.functionToken", map[string]*llx.RawData{
		"__id": llx.StringData("scaleway.functionToken/" + id),
		"id":   llx.StringData(id),
	})
	require.NoError(t, err)
	tok := res.(*mqlScalewayFunctionToken)
	tok.cacheFunctionID = functionID
	tok.cacheNamespaceID = namespaceID
	return tok
}

func TestFunctionTokenReferences(t *testing.T) {
	// Synthetic: one token for a function, one for its namespace, and one for
	// a function outside what the connection lists.
	runtime := testRuntime()
	rt, err := root(runtime)
	require.NoError(t, err)

	fn := testFunction(t, runtime, "f1", "fr-par", "node14")
	nsRes, err := CreateResource(runtime, "scaleway.functionNamespace", map[string]*llx.RawData{
		"__id": llx.StringData("scaleway.functionNamespace/ns1"),
		"id":   llx.StringData("ns1"),
	})
	require.NoError(t, err)
	ns := nsRes.(*mqlScalewayFunctionNamespace)

	fnToken := testFunctionToken(t, runtime, "t1", "f1", "")
	nsToken := testFunctionToken(t, runtime, "t2", "", "ns1")
	stray := testFunctionToken(t, runtime, "t3", "f9", "")
	rt.Functions = plugin.TValue[[]any]{Data: []any{fn}, State: plugin.StateIsSet}
	rt.FunctionNamespaces = plugin.TValue[[]any]{Data: []any{ns}, State: plugin.StateIsSet}
	rt.FunctionTokens = plugin.TValue[[]any]{Data: []any{fnToken, nsToken, stray}, State: plugin.StateIsSet}

	got, err := fn.tokens()
	require.NoError(t, err)
	assert.Equal(t, []any{fnToken}, got, "a function lists only the tokens issued for it")
	got, err = ns.tokens()
	require.NoError(t, err)
	assert.Equal(t, []any{nsToken}, got, "a namespace lists only the tokens issued for the namespace")

	owner, err := fnToken.function()
	require.NoError(t, err)
	assert.Same(t, fn, owner)
	_, err = fnToken.namespace()
	require.NoError(t, err)
	assert.NotZero(t, fnToken.Namespace.State&plugin.StateIsNull, "a function token has no namespace")

	ownerNs, err := nsToken.namespace()
	require.NoError(t, err)
	assert.Same(t, ns, ownerNs)
	_, err = nsToken.function()
	require.NoError(t, err)
	assert.NotZero(t, nsToken.Function.State&plugin.StateIsNull, "a namespace token has no function")

	_, err = stray.function()
	require.NoError(t, err)
	assert.NotZero(t, stray.Function.State&plugin.StateIsNull, "a function outside the list is null")
}
