// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"io"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/aiven/connection"
	"go.mondoo.com/mql/utils/syncx"
)

// fakeAPI serves canned Aiven API responses by request path and records
// every request it receives.
type fakeAPI struct {
	t      *testing.T
	routes map[string]route
	mu     sync.Mutex
	hits   map[string]int
	query  map[string]string
}

type route struct {
	status int
	body   string
	// answer, when set, picks the response from the request body.
	answer func(body string) string
}

func newFakeAPI(t *testing.T, routes map[string]route) (*fakeAPI, *plugin.Runtime) {
	f := &fakeAPI{t: t, routes: routes, hits: map[string]int{}, query: map[string]string{}}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		f.hits[r.URL.Path]++
		f.query[r.URL.Path] = r.URL.RawQuery
		f.mu.Unlock()
		rt, ok := f.routes[r.URL.Path]
		if !ok {
			t.Errorf("unexpected request %s", r.URL.Path)
			w.WriteHeader(http.StatusNotFound)
			_, _ = w.Write([]byte(`{"message":"not found","errors":[]}`))
			return
		}
		body := rt.body
		if rt.answer != nil {
			req, _ := io.ReadAll(r.Body)
			body = rt.answer(string(req))
		}
		status := rt.status
		if status == 0 {
			status = http.StatusOK
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		_, _ = w.Write([]byte(body))
	}))
	t.Cleanup(srv.Close)

	client, err := connection.NewClient("test-token", srv.URL, srv.Client())
	require.NoError(t, err)
	runtime := &plugin.Runtime{
		Resources:  &syncx.Map[plugin.Resource]{},
		Connection: connection.NewTestConnection(client),
	}
	return f, runtime
}

func (f *fakeAPI) hitCount(path string) int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.hits[path]
}

func TestTimeDataReportsZeroAsNull(t *testing.T) {
	// Synthetic: the SDK decodes an absent timestamp to the zero time.
	assert.Nil(t, timeData(time.Time{}).Value)
	assert.Nil(t, timePtrData(nil).Value)

	ts := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	got := timeData(ts).Value.(*time.Time)
	assert.True(t, got.Equal(ts))
}

func TestParseTime(t *testing.T) {
	// Synthetic: event timestamps are ISO 8601 strings, per
	// https://api.aiven.io/doc/#tag/Project/operation/ProjectGetEventLogs
	got := parseTime("2026-03-01T10:20:30.123456Z")
	require.NotNil(t, got)
	assert.Equal(t, 2026, got.Year())
	assert.Equal(t, 123456000, got.Nanosecond())

	assert.Nil(t, parseTime(""))
	assert.Nil(t, parseTime("yesterday"))
}

func TestRootProjectsAndOrganizations(t *testing.T) {
	// Synthetic: from https://api.aiven.io/doc/#tag/Project/operation/ProjectList
	// and https://api.aiven.io/doc/#tag/Organizations/operation/UserOrganizationsList
	api, runtime := newFakeAPI(t, map[string]route{
		"/v1/organizations": {body: `{"organizations":[
			{"organization_id":"org1","organization_name":"Acme","tier":"business","account_id":"a1",
			 "create_time":"2024-01-01T00:00:00Z","update_time":"2024-02-01T00:00:00Z"}]}`},
		"/v1/project": {body: `{"projects":[
			{"project_name":"prod","organization_id":"org1","default_cloud":"aws-eu-central-1",
			 "billing_group_id":"bg1","billing_group_name":"Main","tags":{"env":"prod"},
			 "tech_emails":[{"email":"ops@example.com"}]},
			{"project_name":"other","organization_id":"org2","default_cloud":"google-europe-west1"}]}`},
	})
	root := &mqlAiven{MqlRuntime: runtime}

	orgs, err := root.organizations()
	require.NoError(t, err)
	require.Len(t, orgs, 1)
	org := orgs[0].(*mqlAivenOrganization)
	assert.Equal(t, "Acme", org.Name.Data)
	assert.Equal(t, "business", org.Tier.Data)

	// organization.projects keeps only the organization's own projects.
	projects, err := org.projects()
	require.NoError(t, err)
	require.Len(t, projects, 1)
	p := projects[0].(*mqlAivenProject)
	assert.Equal(t, "prod", p.Name.Data)
	assert.Equal(t, map[string]any{"env": "prod"}, p.Tags.Data)
	assert.Equal(t, []any{"ops@example.com"}, p.TechnicalEmails.Data)

	// The project's organization resolves to the same resource, and the org
	// and project lists are each read once.
	gotOrg, err := p.organization()
	require.NoError(t, err)
	assert.Same(t, org, gotOrg)

	all, err := root.projects()
	require.NoError(t, err)
	assert.Len(t, all, 2)
	other := all[1].(*mqlAivenProject)
	missing, err := other.organization()
	require.NoError(t, err)
	assert.Nil(t, missing)
	assert.True(t, other.Organization.IsNull())

	assert.Equal(t, 1, api.hitCount("/v1/organizations"))
	assert.Equal(t, 1, api.hitCount("/v1/project"))
}

// Synthetic: present, empty, absent and non-string init arguments; no live
// account showed this.
func TestStringArg(t *testing.T) {
	args := map[string]*llx.RawData{"name": llx.StringData("prod"), "empty": llx.StringData(""), "num": llx.IntData(1)}
	got, ok := stringArg(args, "name")
	assert.True(t, ok)
	assert.Equal(t, "prod", got)
	for _, key := range []string{"empty", "num", "absent"} {
		_, ok := stringArg(args, key)
		assert.False(t, ok, key)
	}
	assert.Equal(t, `with id "a" and name "b"`, describeLookup(map[string]string{"name": "b", "id": "a", "x": ""}))
}

// Synthetic: duplicate keys in one list; no live account showed this.
func TestIndexByFirstRecordWins(t *testing.T) {
	type item struct{ id, name string }
	items := []item{{"1", "a"}, {"2", "b"}, {"1", "c"}}
	byID := indexBy(items, func(i *item) string { return i.id })
	require.Len(t, byID, 2)
	assert.Equal(t, "a", byID["1"].name, "a linear scan returns the first match, the index has to agree")
	assert.Same(t, &items[1], byID["2"], "the index points into the cached slice instead of copying")
}

// Synthetic: more calls than the bound; no live account showed this.
func TestForEachBoundedRunsEveryIndexWithinTheBound(t *testing.T) {
	const n = 40
	var mu sync.Mutex
	inFlight, peak := 0, 0
	done := make([]bool, n)
	forEachBounded(n, func(i int) {
		mu.Lock()
		inFlight++
		if inFlight > peak {
			peak = inFlight
		}
		mu.Unlock()
		time.Sleep(time.Millisecond)
		mu.Lock()
		inFlight--
		done[i] = true
		mu.Unlock()
	})
	for i, d := range done {
		assert.True(t, d, "index %d ran", i)
	}
	assert.LessOrEqual(t, peak, maxConcurrentRequests)
	assert.Greater(t, peak, 1, "calls run concurrently")

	forEachBounded(0, func(int) { t.Fatal("no call for zero items") })
}
