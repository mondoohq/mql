// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"testing"
	"time"

	"github.com/digitalocean/godo"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/llx"
)

// Synthetic: cursor paging as the Signals endpoints report it; no live account was checked.
func TestSignalsNextCursor(t *testing.T) {
	next, err := signalsNextCursor(godo.SignalsPageInfo{HasNextPage: true, EndCursor: "c2"})
	require.NoError(t, err)
	assert.Equal(t, "c2", next)

	next, err = signalsNextCursor(godo.SignalsPageInfo{HasNextPage: false, EndCursor: "c9"})
	require.NoError(t, err)
	assert.Equal(t, "", next, "the last page ends the walk even when it names a cursor")

	_, err = signalsNextCursor(godo.SignalsPageInfo{HasNextPage: true})
	assert.Error(t, err, "more pages without a cursor must not read as a complete list")
}

// Synthetic: Unix-second timestamps; zero and absent are null, not 1970.
func TestUnixTime(t *testing.T) {
	assert.Nil(t, unixTime(nil))
	zero := int64(0)
	assert.Nil(t, unixTime(&zero))
	sec := int64(1791036405)
	assert.Equal(t, time.Date(2026, 10, 3, 14, 6, 45, 0, time.UTC), *unixTime(&sec))
}

// Synthetic: the export list walks its cursor to the last page; no live account was checked.
func TestListSignalsExportsFollowsCursor(t *testing.T) {
	var afters []string
	client := newTestGodoClient(t, func(w http.ResponseWriter, r *http.Request) {
		assert.Equal(t, "/v1/signals/exports", r.URL.Path)
		assert.Equal(t, "", r.URL.Query().Get("environment_id"), "the team-wide list names no environment")
		after := r.URL.Query().Get("after")
		afters = append(afters, after)
		w.Header().Set("Content-Type", "application/json")
		if after == "" {
			fmt.Fprint(w, `{"edges":[{"cursor":"c1","node":{"export_id":"e1","status":"complete","created_at":1}}],"page_info":{"has_next_page":true,"end_cursor":"c1"}}`)
			return
		}
		fmt.Fprint(w, `{"edges":[{"cursor":"c2","node":{"export_id":"e2","status":"pending","created_at":2}}],"page_info":{"has_next_page":false,"end_cursor":"c2"}}`)
	})
	got, err := listSignalsExports(context.Background(), client.Signals)
	require.NoError(t, err)
	require.Len(t, got, 2)
	assert.Equal(t, "e2", got[1].ExportID)
	assert.Equal(t, []string{"", "c1"}, afters)
}

// Synthetic: the deletion list walks its cursor to the last page; no live account was checked.
func TestListSignalsDeletionsFollowsCursor(t *testing.T) {
	client := newTestGodoClient(t, func(w http.ResponseWriter, r *http.Request) {
		assert.Equal(t, "/v1/signals/deletions", r.URL.Path)
		w.Header().Set("Content-Type", "application/json")
		if r.URL.Query().Get("after") == "" {
			fmt.Fprint(w, `{"edges":[{"cursor":"c1","node":{"deletion_id":"d1","type":"agent","status":"running","created_at":2}}],"page_info":{"has_next_page":true,"end_cursor":"c1"}}`)
			return
		}
		fmt.Fprint(w, `{"edges":[{"cursor":"c2","node":{"deletion_id":"d2","type":"inference","status":"complete","created_at":1,"completed_at":5}}],"page_info":{"has_next_page":false}}`)
	})
	got, err := listSignalsDeletions(context.Background(), client.Signals)
	require.NoError(t, err)
	require.Len(t, got, 2)
	assert.Equal(t, "inference", got[1].Type)
}

func argValues(t *testing.T, args map[string]*llx.RawData) map[string]any {
	t.Helper()
	out := map[string]any{}
	for k, v := range args {
		out[k] = v.Value
	}
	return out
}

// Synthetic: an export job in the shape of the OpenAPI spec's export_job schema, filtered by session and signal type; no live account was checked.
func TestSignalsExportArgs(t *testing.T) {
	var j godo.SignalsExportJob
	require.NoError(t, json.Unmarshal([]byte(`{
		"export_id":"e1","agent_id":"old-cfg","environment_id":"cfg-1","status":"complete",
		"filters":{"session_ids":["s1"],"signal_type":["Looping"],"signal_category":"execution","concerning":false,"start_time":1791000000},
		"created_at":1791036000,"completed_at":1791036405,"expires_at":1791122805,"error_message":"secret request body"
	}`), &j))
	args, err := signalsExportArgs(&j)
	require.NoError(t, err)
	got := argValues(t, args)
	assert.Equal(t, "cfg-1", got["environmentId"], "environment_id wins over the deprecated agent_id")
	assert.Equal(t, []any{"s1"}, got["filterSessionIds"])
	assert.Equal(t, []any{"Looping"}, got["filterSignalTypes"])
	assert.Equal(t, "execution", got["filterSignalCategory"])
	assert.Equal(t, false, got["filterConcerning"])
	assert.Equal(t, time.Unix(1791000000, 0).UTC(), *got["filterStartAt"].(*time.Time))
	assert.Nil(t, got["filterEndAt"], "an open window end is null")
	assert.Equal(t, time.Unix(1791122805, 0).UTC(), *got["expiresAt"].(*time.Time))
	raw, err := json.Marshal(got)
	require.NoError(t, err)
	assert.NotContains(t, string(raw), "secret request body")

	// Synthetic: an export still running, from an older job that names only agent_id.
	var pending godo.SignalsExportJob
	require.NoError(t, json.Unmarshal([]byte(`{"export_id":"e2","agent_id":"old-cfg","status":"processing","filters":{},"created_at":1}`), &pending))
	args, err = signalsExportArgs(&pending)
	require.NoError(t, err)
	got = argValues(t, args)
	assert.Equal(t, "old-cfg", got["environmentId"])
	assert.Nil(t, got["completedAt"])
	assert.Nil(t, got["expiresAt"])
	assert.Nil(t, got["filterConcerning"], "no concerning filter is null, not false")
	assert.Equal(t, []any{}, got["filterSessionIds"])
}

// Synthetic: an inference deletion still queued, in the shape of the OpenAPI spec's deletion_job schema; no live account was checked.
func TestSignalsDeletionArgs(t *testing.T) {
	var j godo.SignalsDeletionJob
	require.NoError(t, json.Unmarshal([]byte(`{"team_id":1,"deletion_id":"d1","type":"inference","status":"queued","created_at":1791036000,"started_at":null,"completed_at":null}`), &j))
	args, err := signalsDeletionArgs(&j)
	require.NoError(t, err)
	got := argValues(t, args)
	assert.Equal(t, "inference", got["type"])
	assert.Equal(t, "", got["environmentId"])
	assert.Equal(t, time.Unix(1791036000, 0).UTC(), *got["createdAt"].(*time.Time))
	assert.Nil(t, got["startedAt"])
	assert.Nil(t, got["completedAt"])
}

// Synthetic: a deletion resolves its config from the config listing, and a deleted config reads null; no live account was checked.
func TestSignalsDeletionHostedAgentConfig(t *testing.T) {
	rt := statusRuntime(t, map[string]route{
		"/v2/harness-runtime/configs": {200, `{"configs":[{"id":"cfg-1","name":"reviewer"}]}`},
	})
	r := &mqlDigitaloceanSignalsDeletion{MqlRuntime: rt}
	r.EnvironmentId.Data = "cfg-1"
	c, err := r.hostedAgentConfig()
	require.NoError(t, err)
	require.NotNil(t, c)
	assert.Equal(t, "reviewer", c.Name.Data)

	gone := &mqlDigitaloceanSignalsDeletion{MqlRuntime: rt}
	gone.EnvironmentId.Data = "cfg-deleted"
	c, err = gone.hostedAgentConfig()
	require.NoError(t, err)
	assert.Nil(t, c)
	assert.True(t, gone.HostedAgentConfig.IsNull())
}
