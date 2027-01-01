// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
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

// functionTestAPI is a Functions API client against a server that answers
// every request with the given status and body, and records each request.
func functionTestAPI(t *testing.T, status int, body string, requests *[]*url.URL) *function.API {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		*requests = append(*requests, r.URL)
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		_, _ = w.Write([]byte(body))
	}))
	t.Cleanup(srv.Close)
	client, err := scw.NewClient(
		scw.WithAuth("SCWXXXXXXXXXXXXXXXXX", "11111111-1111-1111-1111-111111111111"),
		scw.WithAPIURL(srv.URL),
		scw.WithHTTPClient(srv.Client()),
	)
	require.NoError(t, err)
	return function.NewAPI(client)
}

func TestListFunctionCrons(t *testing.T) {
	// Synthetic: shaped after https://www.scaleway.com/en/developers/api/serverless-functions/#path-crons-list-all-crons
	// One cron with arguments (carrying a sentinel that must not surface), one
	// with null arguments, one with an empty object, and one of another
	// function that an API ignoring the filter would send along.
	var requests []*url.URL
	api := functionTestAPI(t, http.StatusOK, `{"crons":[
		{"id":"c1","function_id":"f1","schedule":"0 3 * * *","args":{"password":"SENTINEL"},"status":"ready","name":"nightly","region":"nl-ams"},
		{"id":"c2","function_id":"f1","schedule":"*/5 * * * *","args":null,"status":"error","name":"poll"},
		{"id":"c3","function_id":"f1","schedule":"@hourly","args":{},"status":"","name":"empty"},
		{"id":"c4","function_id":"f2","schedule":"0 0 * * *","args":null,"status":"ready","name":"other"}
	],"total_count":4}`, &requests)

	crons, err := listFunctionCrons(api, scw.RegionNlAms, "f1")
	require.NoError(t, err)
	require.Len(t, requests, 1)
	assert.Equal(t, "/functions/v1beta1/regions/nl-ams/crons", requests[0].Path)
	assert.Equal(t, "f1", requests[0].Query().Get("function_id"))
	require.Len(t, crons, 3, "a cron of another function is dropped")

	withArgs := functionCronArgs(crons[0], scw.RegionNlAms)
	assert.Equal(t, "scaleway.functionCron/nl-ams/c1", withArgs["__id"].Value)
	assert.Equal(t, "nightly", withArgs["name"].Value)
	assert.Equal(t, "0 3 * * *", withArgs["schedule"].Value)
	assert.Equal(t, "ready", withArgs["status"].Value)
	assert.Equal(t, true, withArgs["hasArgs"].Value)
	assert.Equal(t, "nl-ams", withArgs["region"].Value)
	assertNoSentinel(t, withArgs)
	for name := range withArgs {
		assert.NotEqual(t, "args", name, "the arguments are not a field")
	}

	// Synthetic: a cron without a region of its own takes its function's.
	nullArgs := functionCronArgs(crons[1], scw.RegionFrPar)
	assert.Equal(t, false, nullArgs["hasArgs"].Value)
	assert.Equal(t, "error", nullArgs["status"].Value)
	assert.Equal(t, "fr-par", nullArgs["region"].Value)
	assert.Equal(t, "scaleway.functionCron/fr-par/c2", nullArgs["__id"].Value)

	// Synthetic: an empty arguments object passes nothing; an absent status
	// is empty, not "unknown".
	emptyArgs := functionCronArgs(crons[2], scw.RegionNlAms)
	assert.Equal(t, false, emptyArgs["hasArgs"].Value)
	assert.Equal(t, "", emptyArgs["status"].Value)
}

func TestListFunctionCronsWithoutFunction(t *testing.T) {
	// Synthetic: a function without an id. The filter would be dropped from
	// the request, so nothing is asked at all.
	var requests []*url.URL
	api := functionTestAPI(t, http.StatusOK, `{"crons":[],"total_count":0}`, &requests)
	_, err := listFunctionCrons(api, scw.RegionFrPar, "")
	assert.ErrorIs(t, err, errFunctionWithoutID)
	_, err = listFunctionDomains(api, scw.RegionFrPar, "")
	assert.ErrorIs(t, err, errFunctionWithoutID)
	assert.Empty(t, requests)
}

func TestListFunctionCronsRefused(t *testing.T) {
	// Synthetic: the key may not read Serverless Functions. The refusal is an
	// error naming the permission set, never an empty list.
	var requests []*url.URL
	api := functionTestAPI(t, http.StatusForbidden, `{"message":"insufficient permissions","type":"permissions_denied"}`, &requests)
	crons, err := listFunctionCrons(api, scw.RegionFrPar, "f1")
	require.ErrorIs(t, err, llx.ErrForbidden)
	assert.Nil(t, crons)
	var classified *llx.Error
	require.ErrorAs(t, err, &classified)
	assert.Contains(t, classified.Error(), "insufficient permissions")

	domains, err := listFunctionDomains(api, scw.RegionFrPar, "f1")
	require.ErrorIs(t, err, llx.ErrForbidden)
	assert.Nil(t, domains)
}

func TestListFunctionDomains(t *testing.T) {
	// Synthetic: shaped after https://www.scaleway.com/en/developers/api/serverless-functions/#path-domains-list-all-domain-name-bindings
	// A ready domain, one in error, and one of another function.
	var requests []*url.URL
	api := functionTestAPI(t, http.StatusOK, `{"domains":[
		{"id":"d1","hostname":"api.example.com","function_id":"f1","url":"https://api.example.com","status":"ready","error_message":null},
		{"id":"d2","hostname":"old.example.com","function_id":"f1","url":"https://old.example.com","status":"error","error_message":"CNAME record not found"},
		{"id":"d3","hostname":"other.example.com","function_id":"f2","url":"https://other.example.com","status":"ready"}
	],"total_count":3}`, &requests)

	domains, err := listFunctionDomains(api, scw.RegionFrPar, "f1")
	require.NoError(t, err)
	require.Len(t, requests, 1)
	assert.Equal(t, "/functions/v1beta1/regions/fr-par/domains", requests[0].Path)
	assert.Equal(t, "f1", requests[0].Query().Get("function_id"))
	require.Len(t, domains, 2, "a domain of another function is dropped")

	ready := functionDomainArgs(domains[0], scw.RegionFrPar)
	assert.Equal(t, "scaleway.functionDomain/fr-par/d1", ready["__id"].Value)
	assert.Equal(t, "api.example.com", ready["hostname"].Value)
	assert.Equal(t, "ready", ready["status"].Value)
	assert.Nil(t, ready["errorMessage"].Value, "no error message is null, not empty")

	failed := functionDomainArgs(domains[1], scw.RegionFrPar)
	assert.Equal(t, "error", failed["status"].Value)
	assert.Equal(t, "CNAME record not found", failed["errorMessage"].Value)
}

func TestListNamespaceTriggers(t *testing.T) {
	// Synthetic: shaped after https://www.scaleway.com/en/developers/api/serverless-functions/#path-triggers-list-all-triggers
	// A Scaleway SQS trigger, a Scaleway NATS trigger, and a trigger on a queue
	// outside Scaleway whose access keys carry a sentinel.
	var requests []*url.URL
	api := functionTestAPI(t, http.StatusOK, `{"total_count":3,"triggers":[
		{"id":"t1","name":"orders","description":"new orders","function_id":"f1","input_type":"scw_sqs","status":"ready",
		 "error_message":null,"region":"fr-par",
		 "scw_sqs_config":{"queue":"orders-queue","mnq_project_id":"proj-2","mnq_region":"nl-ams","mnq_credential_id":"SENTINEL"}},
		{"id":"t2","name":"events","description":"","function_id":"f1","input_type":"scw_nats","status":"error",
		 "error_message":"subject not reachable","region":"fr-par",
		 "scw_nats_config":{"subject":"events.created","mnq_nats_account_id":"nats-1","mnq_project_id":"proj-1","mnq_region":"fr-par","mnq_credential_id":"SENTINEL"}},
		{"id":"t3","name":"external","description":"","function_id":"f2","input_type":"sqs","status":"",
		 "sqs_config":{"endpoint":"SENTINEL","queue_url":"SENTINEL","access_key":"SENTINEL","secret_key":"SENTINEL"}}
	]}`, &requests)

	triggers, err := listNamespaceTriggers(api, functionNamespaceRef{id: "ns1", region: scw.RegionFrPar})
	require.NoError(t, err)
	require.Len(t, requests, 1)
	assert.Equal(t, "/functions/v1beta1/regions/fr-par/triggers", requests[0].Path)
	assert.Equal(t, "ns1", requests[0].Query().Get("namespace_id"))
	assert.False(t, requests[0].Query().Has("project_id"), "the namespace is the only filter")
	require.Len(t, triggers, 3)

	sqs := functionTriggerArgs(triggers[0])
	assert.Equal(t, "scaleway.functionTrigger/fr-par/t1", sqs["__id"].Value)
	assert.Equal(t, "scw_sqs", sqs["inputType"].Value)
	assert.Equal(t, "ready", sqs["status"].Value)
	assert.Equal(t, "orders-queue", sqs["queueName"].Value)
	assert.Equal(t, "nl-ams", sqs["sourceRegion"].Value)
	assert.Equal(t, "fr-par", sqs["region"].Value)
	assert.Nil(t, sqs["subjectName"].Value)
	assert.Nil(t, sqs["natsAccountId"].Value)
	assert.Nil(t, sqs["errorMessage"].Value)
	assert.Equal(t, "proj-2", triggerSourceProjectID(triggers[0]))
	assertNoSentinel(t, sqs)

	nats := functionTriggerArgs(triggers[1])
	assert.Equal(t, "scw_nats", nats["inputType"].Value)
	assert.Equal(t, "events.created", nats["subjectName"].Value)
	assert.Equal(t, "nats-1", nats["natsAccountId"].Value)
	assert.Equal(t, "fr-par", nats["sourceRegion"].Value)
	assert.Equal(t, "subject not reachable", nats["errorMessage"].Value)
	assert.Nil(t, nats["queueName"].Value)
	assert.Equal(t, "proj-1", triggerSourceProjectID(triggers[1]))
	assertNoSentinel(t, nats)

	// Synthetic: a source outside Scaleway shows its type only.
	external := functionTriggerArgs(triggers[2])
	assert.Equal(t, "sqs", external["inputType"].Value)
	assert.Equal(t, "", external["status"].Value)
	assert.Nil(t, external["queueName"].Value)
	assert.Nil(t, external["subjectName"].Value)
	assert.Nil(t, external["sourceRegion"].Value)
	assert.Equal(t, "", triggerSourceProjectID(triggers[2]))
	assertNoSentinel(t, external)
}

// testFunctionTrigger creates a trigger resource of a function, reading from
// a source in the given project.
func testFunctionTrigger(t *testing.T, runtime *plugin.Runtime, id, functionID, sourceProjectID string) *mqlScalewayFunctionTrigger {
	t.Helper()
	res, err := CreateResource(runtime, "scaleway.functionTrigger", map[string]*llx.RawData{
		"__id": llx.StringData("scaleway.functionTrigger/fr-par/" + id),
		"id":   llx.StringData(id),
	})
	require.NoError(t, err)
	trigger := res.(*mqlScalewayFunctionTrigger)
	trigger.cacheFunctionID = functionID
	trigger.cacheSourceProjectID = sourceProjectID
	return trigger
}

func TestFunctionTriggerReferences(t *testing.T) {
	// Synthetic: function f1 in a namespace of project proj-1, and f2 in a
	// namespace whose project was not read.
	runtime := testRuntime()
	rt, err := root(runtime)
	require.NoError(t, err)

	namespace := func(id, projectID string) *mqlScalewayFunctionNamespace {
		res, err := CreateResource(runtime, "scaleway.functionNamespace", map[string]*llx.RawData{
			"__id": llx.StringData("scaleway.functionNamespace/" + id),
			"id":   llx.StringData(id),
		})
		require.NoError(t, err)
		ns := res.(*mqlScalewayFunctionNamespace)
		ns.cacheProjectID = projectID
		return ns
	}
	f1 := testFunction(t, runtime, "f1", "fr-par", "node22")
	f1.cacheNamespaceID = "ns1"
	f2 := testFunction(t, runtime, "f2", "fr-par", "node22")
	f2.cacheNamespaceID = "ns2"

	same := testFunctionTrigger(t, runtime, "same", "f1", "proj-1")
	other := testFunctionTrigger(t, runtime, "other", "f1", "proj-2")
	external := testFunctionTrigger(t, runtime, "external", "f1", "")
	noProject := testFunctionTrigger(t, runtime, "no-project", "f2", "proj-1")
	stray := testFunctionTrigger(t, runtime, "stray", "f9", "proj-1")

	rt.Projects = plugin.TValue[[]any]{Data: testProjects(t, runtime, "proj-1"), State: plugin.StateIsSet}
	rt.FunctionNamespaces = plugin.TValue[[]any]{Data: []any{namespace("ns1", "proj-1"), namespace("ns2", "")}, State: plugin.StateIsSet}
	rt.Functions = plugin.TValue[[]any]{Data: []any{f1, f2}, State: plugin.StateIsSet}
	rt.FunctionTriggers = plugin.TValue[[]any]{Data: []any{same, other, external, noProject, stray}, State: plugin.StateIsSet}

	got, err := f1.triggers()
	require.NoError(t, err)
	assert.Equal(t, []any{same, other, external}, got, "a function lists only its own triggers")

	owner, err := same.function()
	require.NoError(t, err)
	assert.Same(t, f1, owner)
	_, err = stray.function()
	require.NoError(t, err)
	assert.NotZero(t, stray.Function.State&plugin.StateIsNull, "a function outside the list is null")

	project, err := same.sourceProject()
	require.NoError(t, err)
	require.NotNil(t, project)
	assert.Equal(t, "proj-1", project.Id.Data)
	_, err = other.sourceProject()
	require.NoError(t, err)
	assert.NotZero(t, other.SourceProject.State&plugin.StateIsNull, "a project outside the organization's list is null")

	crossed, err := same.sourceInOtherProject()
	require.NoError(t, err)
	assert.False(t, crossed)
	assert.Zero(t, same.SourceInOtherProject.State&plugin.StateIsNull)
	crossed, err = other.sourceInOtherProject()
	require.NoError(t, err)
	assert.True(t, crossed)

	// Synthetic: each unknown side answers null, never "same project".
	for _, tr := range []*mqlScalewayFunctionTrigger{external, noProject, stray} {
		_, err = tr.sourceInOtherProject()
		require.NoError(t, err)
		assert.NotZero(t, tr.SourceInOtherProject.State&plugin.StateIsNull, "trigger %s", tr.Id.Data)
	}
}
