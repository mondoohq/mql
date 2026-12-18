// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"encoding/json"
	"net/http"
	"testing"

	"github.com/cloudflare/cloudflare-go/v7/workers"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
)

func TestWorkerBindingTarget(t *testing.T) {
	for _, tc := range []struct {
		name    string
		binding string
		want    string
	}{
		{name: "k2 stream", binding: `{"name":"EVENTS","type":"k2","stream":"stream-123"}`, want: "stream-123"},
		{name: "pipelines", binding: `{"name":"P","type":"pipelines","pipeline":"my-pipeline"}`, want: "my-pipeline"},
		{name: "r2 bucket", binding: `{"name":"B","type":"r2_bucket","bucket_name":"assets"}`, want: "assets"},
		{name: "d1 legacy id", binding: `{"name":"DB","type":"d1","id":"db-legacy"}`, want: "db-legacy"},
		{name: "durable object in other script", binding: `{"name":"DO","type":"durable_object_namespace","class_name":"Counter","script_name":"svc"}`, want: "svc/Counter"},
		{name: "secret text never exposes value", binding: `{"name":"S","type":"secret_text","text":"hunter2"}`, want: ""},
		{name: "unknown kind", binding: `{"name":"X","type":"something_new","stream":"s"}`, want: ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var b workers.ScriptScriptAndVersionSettingGetResponseBinding
			require.NoError(t, json.Unmarshal([]byte(tc.binding), &b))
			assert.Equal(t, tc.want, workerBindingTarget(b))
		})
	}
}

// newTestWorkerWithSettings builds a worker whose settings endpoint answers
// with the given settings result.
func newTestWorkerWithSettings(t *testing.T, settings string) *mqlCloudflareWorkersWorker {
	t.Helper()
	env := setupTestEnv(t)
	env.Mux.HandleFunc("/accounts/"+testAccountID+"/workers/scripts/my-worker/settings", func(w http.ResponseWriter, r *http.Request) {
		jsonResponse(w, `{"success":true,"errors":[],"messages":[],"result":`+settings+`}`)
	})
	res, err := CreateResource(env.Runtime, ResourceCloudflareWorkersWorker, map[string]*llx.RawData{
		"__id": llx.StringData("cloudflare.workers.worker@" + testAccountID + "/my-worker"),
		"id":   llx.StringData("my-worker"),
	})
	require.NoError(t, err)
	worker := res.(*mqlCloudflareWorkersWorker)
	worker.accountID = testAccountID
	return worker
}

// Synthetic: a Worker with Agents observability and explicit limits; no
// target showed this.
func TestWorkerObservabilityAgentsAndLimits(t *testing.T) {
	worker := newTestWorkerWithSettings(t, `{
		"observability":{"enabled":true,"head_sampling_rate":1,
			"agents":{"enabled":true,"persist":false,"head_sampling_rate":0.25}},
		"limits":{"cpu_ms":50,"subrequests":200}}`)

	enabled, err := worker.observabilityAgentsEnabled()
	require.NoError(t, err)
	assert.True(t, enabled)
	persist, err := worker.observabilityAgentsPersist()
	require.NoError(t, err)
	assert.False(t, persist)
	assert.False(t, worker.ObservabilityAgentsPersist.IsNull())
	rate, err := worker.observabilityAgentsSamplingRate()
	require.NoError(t, err)
	assert.Equal(t, 0.25, rate)
	sub, err := worker.subrequestLimit()
	require.NoError(t, err)
	assert.Equal(t, int64(200), sub)
	cpu, err := worker.cpuLimitMs()
	require.NoError(t, err)
	assert.Equal(t, int64(50), cpu)
}

// Synthetic: a Worker whose settings carry no Agents settings and no limits;
// no target showed this.
func TestWorkerObservabilityAgentsAndLimitsAbsent(t *testing.T) {
	worker := newTestWorkerWithSettings(t, `{"observability":{"enabled":true,"agents":null}}`)

	_, err := worker.observabilityAgentsEnabled()
	require.NoError(t, err)
	assert.Equal(t, plugin.StateIsSet|plugin.StateIsNull, worker.ObservabilityAgentsEnabled.State)
	_, err = worker.observabilityAgentsSamplingRate()
	require.NoError(t, err)
	assert.Equal(t, plugin.StateIsSet|plugin.StateIsNull, worker.ObservabilityAgentsSamplingRate.State)
	_, err = worker.subrequestLimit()
	require.NoError(t, err)
	assert.Equal(t, plugin.StateIsSet|plugin.StateIsNull, worker.SubrequestLimit.State)
	_, err = worker.cpuLimitMs()
	require.NoError(t, err)
	assert.Equal(t, plugin.StateIsSet|plugin.StateIsNull, worker.CpuLimitMs.State)
}

// Synthetic: Agents settings that set no sampling rate of their own; no
// target showed this.
func TestWorkerObservabilityAgentsSamplingRateInherited(t *testing.T) {
	worker := newTestWorkerWithSettings(t, `{"observability":{"enabled":true,"head_sampling_rate":0.5,
		"agents":{"enabled":true,"persist":true,"head_sampling_rate":null}}}`)

	_, err := worker.observabilityAgentsSamplingRate()
	require.NoError(t, err)
	assert.Equal(t, plugin.StateIsSet|plugin.StateIsNull, worker.ObservabilityAgentsSamplingRate.State)
	persist, err := worker.observabilityAgentsPersist()
	require.NoError(t, err)
	assert.True(t, persist)
}
