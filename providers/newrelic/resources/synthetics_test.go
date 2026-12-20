// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"context"
	"encoding/json"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/types"
)

// Synthetic: from https://docs.newrelic.com/docs/apis/nerdgraph/examples/nerdgraph-synthetics-tutorial/
// with the tag keys the Terraform provider reads (publicLocation, runtimeType,
// runtimeTypeVersion, scriptLanguage, legacyRuntime); no live account showed
// this.
const monitorSearchPage = `{"data":{"actor":{"entitySearch":{"results":{"nextCursor":null,"entities":[
  {"guid":"MXxTWU5USHxNT05JVE9SfGFhYQ","name":"checkout api","accountId":1234567,
   "monitorId":"aaa","monitorType":"SCRIPT_API","monitoredUrl":null,"period":15,
   "monitorSummary":{"status":"ENABLED","successRate":0.98,"locationsFailing":1,"locationsRunning":3},
   "tags":[{"key":"publicLocation","values":["Columbus, OH, USA","Frankfurt, DE"]},
           {"key":"runtimeType","values":["NODE_API"]},
           {"key":"runtimeTypeVersion","values":["16.10"]},
           {"key":"scriptLanguage","values":["JAVASCRIPT"]}]},
  {"guid":"MXxTWU5USHxNT05JVE9SfGJiYg","name":"homepage","accountId":1234567,
   "monitorId":"bbb","monitorType":"SIMPLE","monitoredUrl":"https://user:pw@shop.example.com/health?token=abc#x","period":1,
   "monitorSummary":{"status":"DISABLED","successRate":null,"locationsFailing":0,"locationsRunning":0},
   "tags":[{"key":"legacyRuntime","values":["true"]},{"key":"runtimeType","values":["NODE_API"]}]}
]}}}}}`

func TestFetchSyntheticMonitors(t *testing.T) {
	client, script := newScriptedClient(t, monitorSearchPage)

	got, err := fetchSyntheticMonitors(context.Background(), client, 1234567)
	require.NoError(t, err)
	require.Len(t, got, 2)
	assert.Equal(t, "domain = 'SYNTH' AND type = 'MONITOR' AND accountId = 1234567", script.requests[0]["query"])

	api := got[0]
	assert.Equal(t, "SCRIPT_API", api.MonitorType)
	assert.Equal(t, 15, api.Period)
	require.NotNil(t, api.MonitorSummary)
	require.NotNil(t, api.MonitorSummary.SuccessRate)
	assert.InDelta(t, 0.98, *api.MonitorSummary.SuccessRate, 1e-9)
	assert.Equal(t, []string{"Columbus, OH, USA", "Frankfurt, DE"}, tagValues(api.Tags, "publicLocation"))

	legacy, rt, rv := monitorRuntime(api.Tags)
	assert.False(t, legacy)
	assert.Equal(t, "NODE_API", rt)
	assert.Equal(t, "16.10", rv)

	simple := got[1]
	assert.Nil(t, simple.MonitorSummary.SuccessRate, "no recent runs is null, not a 0% success rate")
	legacy, rt, rv = monitorRuntime(simple.Tags)
	assert.True(t, legacy)
	assert.Empty(t, rt, "a legacy monitor reports no current runtime")
	assert.Empty(t, rv)
}

func TestMonitorRuntimeWithoutTags(t *testing.T) {
	// Synthetic: a SIMPLE monitor carries no runtime tags; no live account showed this.
	legacy, rt, rv := monitorRuntime(nil)
	assert.False(t, legacy)
	assert.Empty(t, rt)
	assert.Empty(t, rv)
}

func TestSanitizeMonitoredURL(t *testing.T) {
	// Synthetic: URL shapes chosen to cover every part that can carry a secret.
	cases := map[string]string{
		"":                                "",
		"https://shop.example.com/health": "https://shop.example.com/health",
		"https://user:pw@shop.example.com/h?t=1#f":   "https://shop.example.com/h",
		"http://10.0.0.1:8080/?apikey=NRAK-ABC":      "http://10.0.0.1:8080/",
		"shop.example.com/health":                    "",
		"://bad":                                     "",
		"https://hooks.example.com/services/T0/B0/x": "https://hooks.example.com/services/T0/B0/x",
	}
	for in, want := range cases {
		assert.Equal(t, want, sanitizeMonitoredURL(in), "input %q", in)
	}
}

// Synthetic: tags with and without values; no live account showed this.
func TestTagsDict(t *testing.T) {
	got := tagsDict([]apiEntityTag{{Key: "team", Values: []string{"a", "b"}}, {Key: "env", Values: nil}})
	assert.Equal(t, map[string]any{"team": []any{"a", "b"}, "env": []any{}}, got)
}

// Synthetic: from https://docs.newrelic.com/docs/synthetics/synthetic-monitoring/using-monitors/store-secure-credentials-scripted-browsers-api-tests/
// and the SecureCredentialEntityOutline type in newrelic-client-go v2.93.1; no
// live account showed this.
func TestFetchSecureCredentials(t *testing.T) {
	client, script := newScriptedClient(t, `{"data":{"actor":{"entitySearch":{"results":{"nextCursor":"n1","entities":[
	  {"guid":"g1","name":"API_TOKEN","accountId":1234567,"description":"payments api",
	   "updatedAt":1714557600000,"secureCredentialSummary":{"monitorCount":2,"failingMonitorCount":1}}]}}}}}`,
		`{"data":{"actor":{"entitySearch":{"results":{"nextCursor":null,"entities":[
	  {"guid":"g2","name":"UNUSED","accountId":1234567}]}}}}}`)

	got, err := fetchSecureCredentials(context.Background(), client, 1234567)
	require.NoError(t, err)
	require.Len(t, got, 2)
	assert.Equal(t, "domain = 'SYNTH' AND type = 'SECURE_CRED' AND accountId = 1234567", script.requests[0]["query"])
	assert.Equal(t, "n1", script.requests[1]["cursor"])

	assert.Equal(t, "API_TOKEN", got[0].Name)
	require.NotNil(t, got[0].UpdatedAt.Time())
	assert.Equal(t, int64(1714557600), got[0].UpdatedAt.Time().Unix(), "updatedAt is epoch milliseconds")
	assert.Equal(t, 2, got[0].SecureCredentialSummary.MonitorCount)

	assert.Nil(t, got[1].SecureCredentialSummary)
	assert.Nil(t, got[1].UpdatedAt.Time())
}

// Synthetic: a credential payload carrying a value field; no live account
// showed this.
func TestSecureCredentialsQuerySelectsNoValue(t *testing.T) {
	assert.NotContains(t, secureCredentialsQuery, "value")
	var c apiSecureCredential
	require.NoError(t, json.Unmarshal([]byte(`{"name":"K","value":"s3cr3t"}`), &c))
	out, err := json.Marshal(c)
	require.NoError(t, err)
	assert.NotContains(t, string(out), "s3cr3t")
}

func TestSyntheticMonitorResource(t *testing.T) {
	runtime := newRoutedRuntime(t, 1234567, map[string]string{
		"SyntheticMonitorEntityOutline": monitorSearchPage,
		"accounts":                      accountsRoute(1234567),
	})
	root := &mqlNewrelic{MqlRuntime: runtime}

	list, err := root.syntheticMonitors()
	require.NoError(t, err)
	require.Len(t, list, 2)

	api := list[0].(*mqlNewrelicSyntheticMonitor)
	assert.Equal(t, "SCRIPT_API", api.Type.Data)
	assert.Equal(t, "ENABLED", api.Status.Data)
	assert.Equal(t, int64(15), api.PeriodMinutes.Data)
	assert.Equal(t, []any{"Columbus, OH, USA", "Frankfurt, DE"}, api.LocationsPublic.Data)
	assert.Equal(t, "NODE_API", api.RuntimeType.Data)
	assert.InDelta(t, 0.98, api.SuccessRate.Data, 1e-9)

	simple := list[1].(*mqlNewrelicSyntheticMonitor)
	assert.Equal(t, "https://shop.example.com/health", simple.Uri.Data, "credentials, query and fragment are stripped")
	assert.True(t, simple.LegacyRuntime.Data)
	assert.Empty(t, simple.RuntimeType.Data)

	account, err := simple.account()
	require.NoError(t, err)
	assert.Equal(t, int64(1234567), account.Id.Data)
}

// Synthetic: a monitor entity without a monitorSummary block; no live account
// showed this.
func TestMonitorSummaryData(t *testing.T) {
	status, rate, failing, running := monitorSummaryData(apiSyntheticMonitor{})
	for name, d := range map[string]*llx.RawData{"status": status, "successRate": rate, "locationsFailing": failing, "locationsRunning": running} {
		assert.Nil(t, d.Value, "%s is null without a summary, not an empty or zero value", name)
	}
	assert.Equal(t, types.String, status.Type)
	assert.Equal(t, types.Int, failing.Type)

	var m apiSyntheticMonitor
	require.NoError(t, json.Unmarshal([]byte(`{"monitorSummary":{"status":"ENABLED","successRate":null,"locationsFailing":0,"locationsRunning":2}}`), &m))
	status, rate, failing, running = monitorSummaryData(m)
	assert.Equal(t, "ENABLED", status.Value)
	assert.Nil(t, rate.Value)
	assert.Equal(t, int64(0), failing.Value, "a reported zero stays zero")
	assert.Equal(t, int64(2), running.Value)
}

// Synthetic: a secure credential entity without a secureCredentialSummary
// block; no live account showed this.
func TestCredentialSummaryData(t *testing.T) {
	monitors, failing := credentialSummaryData(apiSecureCredential{})
	assert.Nil(t, monitors.Value, "no summary is null, not an unused credential")
	assert.Nil(t, failing.Value)

	var c apiSecureCredential
	require.NoError(t, json.Unmarshal([]byte(`{"secureCredentialSummary":{"monitorCount":2,"failingMonitorCount":0}}`), &c))
	monitors, failing = credentialSummaryData(c)
	assert.Equal(t, int64(2), monitors.Value)
	assert.Equal(t, int64(0), failing.Value)
}

func TestInitNewrelicSyntheticMonitor(t *testing.T) {
	runtime := newRoutedRuntime(t, 1234567, map[string]string{
		"SyntheticMonitorEntityOutline": monitorSearchPage,
	})

	_, res, err := initNewrelicSyntheticMonitor(runtime, map[string]*llx.RawData{"guid": llx.StringData("MXxTWU5USHxNT05JVE9SfGJiYg")})
	require.NoError(t, err)
	require.NotNil(t, res)
	assert.Equal(t, "bbb", res.(*mqlNewrelicSyntheticMonitor).Id.Data)

	_, res, err = initNewrelicSyntheticMonitor(runtime, map[string]*llx.RawData{"id": llx.StringData("zzz")})
	require.Error(t, err)
	assert.Nil(t, res)
}
