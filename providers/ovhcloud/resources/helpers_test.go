// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/inventory"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers-sdk/v1/vault"
	"go.mondoo.com/mql/providers/ovhcloud/connection"
)

// The fixtures in this package follow the response models of the OVHcloud
// API schemas (https://eu.api.ovh.com/1.0/<api>.json and
// https://eu.api.ovh.com/v2/<api>.json). None were measured on a live
// account; each fixture names the schema and model it follows.

// apiRoute is one canned answer of the fake API.
type apiRoute struct {
	status int
	body   string
	next   string // X-Pagination-Cursor-Next
}

func ok(body string) apiRoute { return apiRoute{status: 200, body: body} }

func status(code int, body string) apiRoute { return apiRoute{status: code, body: body} }

// fakeAPI serves canned answers keyed by path. A v2 page after the first is
// keyed by path + "#" + cursor, a v1 page after a marker by path + "?marker=" +
// marker. A marker page of a known path that has no route is empty, which is
// how a v1 list ends.
type fakeAPI struct {
	mu     sync.Mutex
	routes map[string]apiRoute
	hits   map[string]int
}

func newFakeAPI(t *testing.T, routes map[string]apiRoute) (*fakeAPI, *httptest.Server) {
	t.Helper()
	f := &fakeAPI{routes: routes, hits: map[string]int{}}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/1.0/auth/time" {
			_, _ = w.Write([]byte(jsonNumber(time.Now().Unix())))
			return
		}
		key := strings.TrimPrefix(r.URL.Path, "/1.0")
		if c := r.Header.Get("X-Pagination-Cursor"); c != "" {
			key += "#" + c
		}
		marker := r.URL.Query().Get("marker")
		f.mu.Lock()
		_, known := f.routes[key]
		if marker != "" {
			key += "?marker=" + marker
		}
		f.hits[key]++
		route, found := f.routes[key]
		f.mu.Unlock()
		if !found && known && marker != "" {
			route, found = ok(`[]`), true
		}
		if !found {
			w.WriteHeader(http.StatusNotFound)
			_, _ = w.Write([]byte(`{"class":"Client::NotFound","message":"The requested object (` + key + `) does not exist"}`))
			return
		}
		if route.next != "" {
			w.Header().Set("X-Pagination-Cursor-Next", route.next)
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(route.status)
		_, _ = w.Write([]byte(route.body))
	}))
	t.Cleanup(srv.Close)
	return f, srv
}

func (f *fakeAPI) hitCount(key string) int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.hits[key]
}

func jsonNumber(n int64) string {
	b, _ := json.Marshal(n)
	return string(b)
}

// newTestRuntime connects a runtime to the fake API with application key
// authentication.
func newTestRuntime(t *testing.T, routes map[string]apiRoute) (*plugin.Runtime, *fakeAPI) {
	t.Helper()
	f, srv := newFakeAPI(t, routes)
	conf := &inventory.Config{
		Type: "ovhcloud",
		Options: map[string]string{
			connection.OptionEndpoint:       srv.URL + "/1.0",
			connection.OptionApplicationKey: "test-app-key",
		},
		Credentials: []*vault.Credential{
			vault.NewPasswordCredential(connection.CredApplicationSecret, "test-app-secret"),
			vault.NewPasswordCredential(connection.CredConsumerKey, "test-consumer-key"),
		},
	}
	asset := &inventory.Asset{Connections: []*inventory.Config{conf}}
	conn, err := connection.NewOvhcloudConnection(1, asset, conf)
	require.NoError(t, err)
	return plugin.NewRuntime(conn, nil, false, CreateResource, NewResource, GetData, SetData, nil), f
}

func newRoot(t *testing.T, runtime *plugin.Runtime) *mqlOvhcloud {
	t.Helper()
	res, err := NewResource(runtime, ResourceOvhcloud, map[string]*llx.RawData{})
	require.NoError(t, err)
	return res.(*mqlOvhcloud)
}

func TestOvhTimeDecode(t *testing.T) {
	cases := []struct {
		name string
		in   string
		want *time.Time
	}{
		// Synthetic: the datetime format of the v1 API models (me.json); no target showed this.
		{"offset", `"2024-03-01T10:20:30+01:00"`, ptrTime(time.Date(2024, 3, 1, 9, 20, 30, 0, time.UTC))},
		// Synthetic: the datetime format of the v2 API models (iam.json); no target showed this.
		{"utc fraction", `"2024-03-01T09:20:30.123Z"`, ptrTime(time.Date(2024, 3, 1, 9, 20, 30, 123000000, time.UTC))},
		// Synthetic: date-only values (domain.json expirationDate in older records).
		{"date only", `"2025-12-31"`, ptrTime(time.Date(2025, 12, 31, 0, 0, 0, 0, time.UTC))},
		// Synthetic: absent values must read as null, never as year 1.
		{"null", `null`, nil},
		{"empty", `""`, nil},
		{"garbage", `"not a date"`, nil},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var o ovhTime
			require.NoError(t, json.Unmarshal([]byte(tc.in), &o))
			if tc.want == nil {
				assert.Nil(t, o.Time())
				return
			}
			require.NotNil(t, o.Time())
			assert.True(t, tc.want.Equal(*o.Time()), "got %v want %v", o.Time(), tc.want)
		})
	}
}

func ptrTime(t time.Time) *time.Time { return &t }

func TestToDictNumbersAndAbsence(t *testing.T) {
	// Synthetic: struct-to-dict conversion keeps numbers as float64 and absent
	// records as nil; no target showed this.
	d, err := toDict(struct {
		Port *int64 `json:"port"`
		Name string `json:"name"`
	}{Port: new(int64), Name: "x"})
	require.NoError(t, err)
	assert.Equal(t, map[string]any{"port": float64(0), "name": "x"}, d)

	var nilRule *struct{ Mode string }
	d, err = toDict(nilRule)
	require.NoError(t, err)
	assert.Nil(t, d)
}

func TestIsAnyAddress(t *testing.T) {
	// Synthetic: CIDR blocks as the API writes ipBlock values; no target showed this.
	assert.True(t, isAnyAddress("0.0.0.0/0"))
	assert.True(t, isAnyAddress("::/0"))
	assert.True(t, isAnyAddress(" 0.0.0.0/0 "))
	assert.False(t, isAnyAddress("10.0.0.0/8"))
	assert.False(t, isAnyAddress("203.0.113.7/32"))
	assert.False(t, isAnyAddress(""))
}

func TestFetchEachSkipsVanishedAndFailsOnRefusal(t *testing.T) {
	// Synthetic: a service deleted between list and detail read answers 404
	// (me.json error model); no target showed this.
	runtime, _ := newTestRuntime(t, map[string]apiRoute{
		"/domain/zone/a.example": ok(`{"name":"a.example"}`),
		"/domain/zone/c.example": ok(`{"name":"c.example"}`),
	})
	list, err := fetchEach(runtime, []string{"a.example", "b.example", "c.example"}, newDomainZone)
	require.NoError(t, err)
	require.Len(t, list, 2)
	assert.Equal(t, "a.example", list[0].(*mqlOvhcloudDomainZone).Name.Data)
	assert.Equal(t, "c.example", list[1].(*mqlOvhcloudDomainZone).Name.Data)

	// Synthetic: a consumer key without the route answers 403 "This call has
	// not been granted"; the list must fail, not shrink.
	runtime, _ = newTestRuntime(t, map[string]apiRoute{
		"/domain/zone/a.example": ok(`{"name":"a.example"}`),
		"/domain/zone/b.example": status(403, `{"class":"Client::Forbidden","message":"This call has not been granted"}`),
	})
	_, err = fetchEach(runtime, []string{"a.example", "b.example"}, newDomainZone)
	require.Error(t, err)
	assert.True(t, errors.Is(err, llx.ErrForbidden))
}
