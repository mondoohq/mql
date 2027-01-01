// Copyright Mondoo, Inc. 2024, 2027
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"
	"time"

	audit "github.com/scaleway/scaleway-sdk-go/api/audit_trail/v1alpha1"
	"github.com/scaleway/scaleway-sdk-go/scw"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Synthetic: from https://www.scaleway.com/en/developers/api/audit-trail/#path-events-list-events
// The request body carries a sentinel to prove it is never mapped.
const auditEventsDoc = `{
  "events": [{
    "id": "5a1e2f7c-8d3b-4c55-9b0e-2f1a6c7d8e90",
    "recorded_at": "2026-11-30T08:15:00Z",
    "locality": "fr-par-1",
    "principal": {"id": "0c3d7ee8-5f5e-4ae8-a3f4-8c7ea0f2f1c4"},
    "organization_id": "d6b8c9a2-3f44-4c3f-9a33-3c0e1f6a7b21",
    "project_id": "b4bd99e0-b389-11ed-afa1-0242ac120002",
    "source_ip": "203.0.113.7",
    "user_agent": "scaleway-sdk-go/v1.0.0-beta.7+dev (go1.24; linux; amd64) terraform-provider/2.60.0",
    "product_name": "instance",
    "service_name": "scaleway.instance.v1.Api",
    "method_name": "DeleteServer",
    "resources": [],
    "request_id": "8f9e0d1c-2b3a-4c5d-6e7f-8091a2b3c4d5",
    "request_body": {"password": "SENTINEL"},
    "status_code": 403
  }],
  "next_page_token": "abc"
}`

func decodeAuditEvents(t *testing.T, body string) []*audit.Event {
	t.Helper()
	var resp audit.ListEventsResponse
	require.NoError(t, json.Unmarshal([]byte(body), &resp))
	return resp.Events
}

func TestAuditEventArgs(t *testing.T) {
	events := decodeAuditEvents(t, auditEventsDoc)
	require.Len(t, events, 1)

	args := auditEventArgs(events[0])
	assert.Equal(t, "scaleway.auditTrail.event/5a1e2f7c-8d3b-4c55-9b0e-2f1a6c7d8e90", args["__id"].Value)
	assert.Equal(t, time.Date(2026, 11, 30, 8, 15, 0, 0, time.UTC), *args["recordedAt"].Value.(*time.Time))
	assert.Equal(t, "fr-par-1", args["locality"].Value)
	assert.Equal(t, "instance", args["productName"].Value)
	assert.Equal(t, "scaleway.instance.v1.Api", args["serviceName"].Value)
	assert.Equal(t, "DeleteServer", args["methodName"].Value)
	assert.Equal(t, int64(403), args["statusCode"].Value)
	assert.Equal(t, "203.0.113.7", args["sourceIp"].Value)
	assert.Contains(t, args["userAgent"].Value, "terraform-provider")
	for name, v := range args {
		if str, ok := v.Value.(string); ok {
			assert.NotContains(t, str, "SENTINEL", "field %s carries the request body", name)
		}
	}
}

func TestAuditEventArgsAbsentValues(t *testing.T) {
	// Synthetic: an event with no source IP, user agent or timestamp; no
	// documented example shows one.
	events := decodeAuditEvents(t, `{"events":[{"id":"e1","source_ip":null,"user_agent":null,"recorded_at":null}]}`)
	args := auditEventArgs(events[0])
	assert.Equal(t, "", args["sourceIp"].Value)
	assert.Equal(t, "", args["userAgent"].Value)
	assert.Nil(t, args["recordedAt"].Value)
}

func TestNewestEvent(t *testing.T) {
	// Synthetic: one newest event per region, as newestPrincipalEvent returns them.
	at := func(day int) *time.Time {
		ts := time.Date(2026, 11, day, 0, 0, 0, 0, time.UTC)
		return &ts
	}
	parEvent := &audit.Event{ID: "par", RecordedAt: at(10)}
	amsEvent := &audit.Event{ID: "ams", RecordedAt: at(20)}
	undated := &audit.Event{ID: "undated"}

	assert.Same(t, amsEvent, newestEvent([]*audit.Event{parEvent, amsEvent}))
	assert.Same(t, amsEvent, newestEvent([]*audit.Event{amsEvent, parEvent}))
	assert.Same(t, parEvent, newestEvent([]*audit.Event{nil, undated, parEvent}))
	assert.Nil(t, newestEvent(nil))
	assert.Nil(t, newestEvent([]*audit.Event{undated}))
}

func TestNewestPrincipalEvent(t *testing.T) {
	var gotPath string
	var gotQuery url.Values
	calls := 0
	body := auditEventsDoc
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		gotPath = r.URL.Path
		gotQuery = r.URL.Query()
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(body))
	}))
	t.Cleanup(srv.Close)
	client, err := scw.NewClient(
		scw.WithAuth("SCWXXXXXXXXXXXXXXXXX", "11111111-1111-1111-1111-111111111111"),
		scw.WithAPIURL(srv.URL),
		scw.WithHTTPClient(srv.Client()),
		scw.WithDefaultPageSize(100),
	)
	require.NoError(t, err)
	api := audit.NewAPI(client)
	since := time.Date(2026, 9, 1, 0, 0, 0, 0, time.UTC)

	events, err := newestPrincipalEvent(api, scw.RegionNlAms, "org-1", "principal-1", since)
	require.NoError(t, err)
	require.Len(t, events, 1)
	assert.Equal(t, "5a1e2f7c-8d3b-4c55-9b0e-2f1a6c7d8e90", events[0].ID)
	assert.Equal(t, "/audit-trail/v1alpha1/regions/nl-ams/events", gotPath)
	assert.Equal(t, "principal-1", gotQuery.Get("principal_id"))
	assert.Equal(t, "org-1", gotQuery.Get("organization_id"))
	assert.Equal(t, "recorded_at_desc", gotQuery.Get("order_by"))
	// One event is enough, even though the client's default page size is larger.
	assert.Equal(t, "1", gotQuery.Get("page_size"))
	after, err := time.Parse(time.RFC3339, gotQuery.Get("recorded_after"))
	require.NoError(t, err)
	assert.True(t, since.Equal(after))
	// The page token is never followed: only the newest event is wanted.
	assert.Equal(t, 1, calls)

	// Synthetic: no events in the window.
	body = `{"events":[],"next_page_token":null}`
	events, err = newestPrincipalEvent(api, scw.RegionFrPar, "org-1", "principal-1", since)
	require.NoError(t, err)
	assert.Empty(t, events)

	// A principal without an ID is never sent as an unfiltered query, which
	// would return the whole organization's newest event.
	calls = 0
	events, err = newestPrincipalEvent(api, scw.RegionFrPar, "org-1", "", since)
	require.NoError(t, err)
	assert.Empty(t, events)
	assert.Equal(t, 0, calls)
}

func TestTrailArgs(t *testing.T) {
	// Synthetic: from https://www.scaleway.com/en/developers/api/audit-trail/ (Trail).
	var on, off audit.Trail
	require.NoError(t, json.Unmarshal([]byte(`{"organization_id":"org-1","cockpit":{"target_project_id":"proj-1"}}`), &on))
	require.NoError(t, json.Unmarshal([]byte(`{"organization_id":"org-1","cockpit":null}`), &off))

	args, project := trailArgs("org-1", scw.RegionFrPar, &on)
	assert.Equal(t, true, args["cockpitForwardingEnabled"].Value)
	assert.Equal(t, "proj-1", project)
	assert.Equal(t, "fr-par", args["region"].Value)

	args, project = trailArgs("org-1", scw.RegionNlAms, &off)
	assert.Equal(t, false, args["cockpitForwardingEnabled"].Value)
	assert.Equal(t, "", project)

	// The same organization's trails in two regions are two resources.
	a, _ := trailArgs("org-1", scw.RegionFrPar, &off)
	b, _ := trailArgs("org-1", scw.RegionNlAms, &off)
	assert.NotEqual(t, a["__id"].Value, b["__id"].Value)
}

func TestAlertRuleArgs(t *testing.T) {
	// Synthetic: from https://www.scaleway.com/en/developers/api/audit-trail/ (ListAlertRules).
	var resp audit.ListAlertRulesResponse
	require.NoError(t, json.Unmarshal([]byte(`{"alert_rules":[
		{"id":"rule-1","srn":"srn:x","name":"Root login","description":"A login with the owner account","status":"enabled","region":"fr-par"},
		{"id":"rule-2","name":"API key created","description":"","status":"enabling","region":"fr-par"}
	],"total_count":2}`), &resp))

	on := alertRuleArgs(resp.AlertRules[0], scw.RegionFrPar)
	assert.Equal(t, "Root login", on["name"].Value)
	assert.Equal(t, true, on["enabled"].Value)
	// A rule still being enabled is not enabled yet.
	pending := alertRuleArgs(resp.AlertRules[1], scw.RegionFrPar)
	assert.Equal(t, "enabling", pending["status"].Value)
	assert.Equal(t, false, pending["enabled"].Value)
	// A predefined rule has the same id in every region.
	assert.NotEqual(t, on["__id"].Value, alertRuleArgs(resp.AlertRules[0], scw.RegionNlAms)["__id"].Value)
}

func TestCustomAlertRuleArgs(t *testing.T) {
	// Synthetic: from https://www.scaleway.com/en/developers/api/audit-trail/ (ListCustomAlertRules).
	var resp audit.ListCustomAlertRulesResponse
	require.NoError(t, json.Unmarshal([]byte(`{"custom_alert_rules":[
		{"id":"c1","name":"Denied calls","description":"Many denied calls","status":"enabled",
		 "query":"status_code == 403","evaluation_window":"300s","occurrences":10,"severity":"critical",
		 "created_at":"2026-10-01T00:00:00Z","updated_at":"2026-10-02T00:00:00Z","region":"nl-ams"},
		{"id":"c2","name":"No window","description":null,"status":"disabled","query":"true",
		 "evaluation_window":null,"occurrences":1,"severity":"info","region":"nl-ams"}
	],"total_count":2}`), &resp))

	args := customAlertRuleArgs(resp.CustomAlertRules[0], scw.RegionNlAms)
	assert.Equal(t, int64(300), args["evaluationWindowSeconds"].Value)
	assert.Equal(t, int64(10), args["occurrences"].Value)
	assert.Equal(t, "critical", args["severity"].Value)
	assert.Equal(t, "status_code == 403", args["query"].Value)
	assert.Equal(t, true, args["enabled"].Value)

	// Synthetic: absent window and description.
	args = customAlertRuleArgs(resp.CustomAlertRules[1], scw.RegionNlAms)
	assert.Nil(t, args["evaluationWindowSeconds"].Value)
	assert.Equal(t, "", args["description"].Value)
	assert.Equal(t, false, args["enabled"].Value)
}

func TestExportJobArgs(t *testing.T) {
	// Synthetic: from https://www.scaleway.com/en/developers/api/audit-trail/ (ListExportJobs).
	var resp audit.ListExportJobsResponse
	require.NoError(t, json.Unmarshal([]byte(`{"export_jobs":[
		{"id":"j1","name":"to-archive","organization_id":"org-1",
		 "s3":{"bucket":"audit-archive","region":"nl-ams","prefix":"events/","project_id":"proj-1"},
		 "created_at":"2026-09-01T00:00:00Z","last_run_at":"2026-12-01T00:00:00Z","tags":["audit"],
		 "last_status":{"code":"failure","message":"access denied"},"region":"fr-par"},
		{"id":"j2","name":"never-ran","s3":{"bucket":"b","region":"fr-par","prefix":null},"last_run_at":null,"last_status":null,"tags":[],"region":"fr-par"}
	],"total_count":2}`), &resp))

	args := exportJobArgs(resp.ExportJobs[0], scw.RegionFrPar)
	assert.Equal(t, "failure", args["lastStatus"].Value)
	assert.Equal(t, "events/", args["prefix"].Value)
	assert.Equal(t, []any{"audit"}, args["tags"].Value)
	assert.Equal(t, time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC), *args["lastRunAt"].Value.(*time.Time))

	// Synthetic: a job that never ran has no status and no last run.
	args = exportJobArgs(resp.ExportJobs[1], scw.RegionFrPar)
	assert.Nil(t, args["lastStatus"].Value)
	assert.Nil(t, args["lastRunAt"].Value)
	assert.Equal(t, "", args["prefix"].Value)
}

func TestBucketKey(t *testing.T) {
	// Synthetic: the same bucket name in two regions names two buckets.
	assert.NotEqual(t, bucketKey("fr-par", "logs"), bucketKey("nl-ams", "logs"))
}
