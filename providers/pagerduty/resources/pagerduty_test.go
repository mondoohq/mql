// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/inventory"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/pagerduty/connection"
	"go.mondoo.com/mql/utils/syncx"
)

// fixture reads a file from testdata. Every file there is a documented example
// response (see testdata/README.md).
func fixture(t *testing.T, name string) []byte {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("testdata", name))
	require.NoError(t, err)
	return data
}

// defaultRoutes serves each list endpoint its documented example.
func defaultRoutes(t *testing.T) map[string][]byte {
	return map[string][]byte{
		"/users":                 fixture(t, "users.json"),
		"/teams":                 fixture(t, "teams.json"),
		"/teams/PQ9K7I8/members": fixture(t, "team_members.json"),
		"/abilities":             fixture(t, "abilities.json"),
		"/services":              fixture(t, "services.json"),
		"/escalation_policies":   fixture(t, "escalation_policies.json"),
		"/schedules":             fixture(t, "schedules.json"),
		"/schedules/PI7DH85":     fixture(t, "schedule.json"),
		"/business_services":     fixture(t, "business_services.json"),
		"/event_orchestrations":  fixture(t, "event_orchestrations.json"),
		"/extensions":            fixture(t, "extensions.json"),
		"/webhook_subscriptions": fixture(t, "webhook_subscriptions.json"),
	}
}

// testRuntime serves routes from an httptest server and returns the account
// root resource connected to it, plus the requests the server saw.
func testRuntime(t *testing.T, routes map[string][]byte) (*mqlPagerduty, *[]*http.Request) {
	t.Helper()
	// Connecting reads the account subdomain from the user list.
	if _, ok := routes["/users"]; !ok {
		routes["/users"] = fixture(t, "users.json")
	}
	var seen []*http.Request
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seen = append(seen, r)
		body, ok := routes[r.URL.Path]
		if !ok {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusNotFound)
			_, _ = w.Write([]byte(`{"error":{"message":"Not Found","code":2100}}`))
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(body)
	}))
	t.Cleanup(srv.Close)

	asset := &inventory.Asset{}
	conf := &inventory.Config{}
	conn, err := connection.NewConnectionWithClient(1, asset, conf, connection.NewClient("test-token", srv.URL), "us", "test-token")
	require.NoError(t, err)
	runtime := &plugin.Runtime{
		Resources:  &syncx.Map[plugin.Resource]{},
		Connection: conn,
	}
	r, err := root(runtime)
	require.NoError(t, err)
	return r, &seen
}

func TestUrlSchemeHost(t *testing.T) {
	s := func(v string) *string { return &v }

	// Synthetic: from the documented extensions and webhook_subscriptions
	// examples.
	scheme, host := urlSchemeHost(s("https://example.com/receive_a_pagerduty_webhook"))
	assert.Equal(t, "https", *scheme)
	assert.Equal(t, "example.com", *host)

	// Synthetic: user info, port, path and query carry credentials and are
	// dropped; no account showed this.
	scheme, host = urlSchemeHost(s("HTTP://user:pw@Hooks.Example.com:8443/t/abc?token=x"))
	assert.Equal(t, "http", *scheme)
	assert.Equal(t, "hooks.example.com", *host)

	scheme, host = urlSchemeHost(nil)
	assert.Nil(t, scheme)
	assert.Nil(t, host)
	scheme, host = urlSchemeHost(s("   "))
	assert.Nil(t, scheme)
	assert.Nil(t, host)
	scheme, host = urlSchemeHost(s("not a url"))
	assert.Nil(t, scheme)
	assert.Nil(t, host)
}

func TestParseTime(t *testing.T) {
	s := func(v string) *string { return &v }
	// Synthetic: from the documented services example.
	got := parseTime(s("2015-11-06T11:12:51-05:00"))
	require.NotNil(t, got)
	assert.True(t, got.Equal(time.Date(2015, 11, 6, 16, 12, 51, 0, time.UTC)))
	assert.Nil(t, parseTime(nil))
	assert.Nil(t, parseTime(s("")))
	assert.Nil(t, parseTime(s("yesterday")))
}

func TestAbilities(t *testing.T) {
	r, _ := testRuntime(t, defaultRoutes(t))
	abilities := r.GetAbilities()
	require.NoError(t, abilities.Error)
	assert.Equal(t, []any{"teams", "read_only_users", "service_support_hours", "urgencies"}, abilities.Data)
}

// A refused read is an error with its kind, never an empty list (ADR 046).
func TestRefusalIsClassified(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.URL.Path == "/users" {
			_, _ = w.Write([]byte(`{"users":[{"id":"PXPGF42","html_url":"https://acme.pagerduty.com/users/PXPGF42"}],"more":false}`))
			return
		}
		w.WriteHeader(http.StatusPaymentRequired)
		_, _ = w.Write([]byte(`{"error":{"message":"Payment Required","code":2014}}`))
	}))
	t.Cleanup(srv.Close)
	conn, err := connection.NewConnectionWithClient(1, &inventory.Asset{}, &inventory.Config{},
		connection.NewClient("test-token", srv.URL), "us", "test-token")
	require.NoError(t, err)
	runtime := &plugin.Runtime{Resources: &syncx.Map[plugin.Resource]{}, Connection: conn}
	r, err := root(runtime)
	require.NoError(t, err)

	bs := r.GetBusinessServices()
	require.Error(t, bs.Error)
	assert.Equal(t, llx.ErrorKind_ERROR_KIND_NOT_APPLICABLE, llx.KindOf(bs.Error))
}

// Synthetic: an item naming the same id twice, and an empty id; no account
// showed this.
func TestReverseIndex(t *testing.T) {
	type rec struct{ keys []string }
	a, b := &rec{[]string{"T1", "T2", "T1", ""}}, &rec{[]string{"T1"}}
	idx := reverseIndex([]any{a, b}, func(r *rec) []string { return r.keys })
	assert.Equal(t, map[string][]any{"T1": {a, b}, "T2": {a}}, idx)
}

// Synthetic: a failed build is retried, a successful one is kept.
func TestLazyIndexDoesNotKeepFailures(t *testing.T) {
	var l lazyIndex[map[string]int]
	calls := 0
	_, err := l.get(func() (map[string]int, error) { calls++; return nil, errors.New("503") })
	require.Error(t, err)
	build := func() (map[string]int, error) { calls++; return map[string]int{"a": 1}, nil }
	m, err := l.get(build)
	require.NoError(t, err)
	assert.Equal(t, 1, m["a"])
	_, err = l.get(build)
	require.NoError(t, err)
	assert.Equal(t, 2, calls)
}

// Synthetic: from the documented list examples. The escalation policy
// PANZZEQ targets user PEYSGVF and schedule PI7DH85, which has PEYSGVF on it;
// team PQ9K7I8 owns service PIJ90N7 and policy PANZZEQ.
func TestReverseEdges(t *testing.T) {
	r, _ := testRuntime(t, defaultRoutes(t))

	teams := r.GetTeams()
	require.NoError(t, teams.Error)
	team := teams.Data[0].(*mqlPagerdutyTeam)
	svcs := team.GetServices()
	require.NoError(t, svcs.Error)
	require.Len(t, svcs.Data, 1)
	assert.Equal(t, "PIJ90N7", svcs.Data[0].(*mqlPagerdutyService).Id.Data)
	pols := team.GetEscalationPolicies()
	require.NoError(t, pols.Error)
	require.Len(t, pols.Data, 1)
	assert.Equal(t, "PANZZEQ", pols.Data[0].(*mqlPagerdutyEscalationPolicy).Id.Data)
	scheds := team.GetSchedules()
	require.NoError(t, scheds.Error)
	assert.Empty(t, scheds.Data)

	onSchedules, err := reverse(r.MqlRuntime, "PEYSGVF", (*mqlPagerduty).schedulesByUser)
	require.NoError(t, err)
	require.Len(t, onSchedules, 1)
	assert.Equal(t, "PI7DH85", onSchedules[0].(*mqlPagerdutySchedule).Id.Data)
	direct, err := reverse(r.MqlRuntime, "PEYSGVF", (*mqlPagerduty).policiesByUser)
	require.NoError(t, err)
	require.Len(t, direct, 1)
	assert.Equal(t, "PANZZEQ", direct[0].(*mqlPagerdutyEscalationPolicy).Id.Data)

	users := r.GetUsers()
	require.NoError(t, users.Error)
	u := users.Data[0].(*mqlPagerdutyUser)
	us := u.GetSchedules()
	require.NoError(t, us.Error)
	assert.Empty(t, us.Data)
	up := u.GetEscalationPolicies()
	require.NoError(t, up.Error)
	assert.Empty(t, up.Data)
}

// Synthetic: from the documented list examples.
func TestInitByID(t *testing.T) {
	r, seen := testRuntime(t, defaultRoutes(t))
	users := r.GetUsers()
	require.NoError(t, users.Error)
	listed := users.Data[1].(*mqlPagerdutyUser)

	res, err := NewResource(r.MqlRuntime, "pagerduty.user", map[string]*llx.RawData{"id": llx.StringData(listed.Id.Data)})
	require.NoError(t, err)
	assert.Same(t, listed, res)

	svc, err := NewResource(r.MqlRuntime, "pagerduty.service", map[string]*llx.RawData{"id": llx.StringData("PIJ90N7")})
	require.NoError(t, err)
	assert.Equal(t, "PIJ90N7", svc.(*mqlPagerdutyService).Id.Data)

	_, err = NewResource(r.MqlRuntime, "pagerduty.team", map[string]*llx.RawData{"id": llx.StringData("PNOTHERE")})
	require.ErrorContains(t, err, `pagerduty.team with id "PNOTHERE" not found`)

	_, err = NewResource(r.MqlRuntime, "pagerduty.schedule", map[string]*llx.RawData{})
	require.ErrorContains(t, err, "requires an id")

	// lookups resolve against the list already read, one request per list
	paths := map[string]int{}
	for _, req := range *seen {
		paths[req.URL.Path]++
	}
	assert.Equal(t, 1, paths["/services"])
	assert.Equal(t, 1, paths["/teams"])
}
