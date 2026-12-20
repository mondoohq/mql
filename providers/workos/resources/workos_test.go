// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"net/http"
	"net/http/httptest"
	"strconv"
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
	"go.mondoo.com/mql/providers/workos/connection"
)

// No live WorkOS environment was available. The fixtures are built from the
// response examples in the WorkOS API reference and the models of the
// official WorkOS Go SDK (github.com/workos/workos-go v11.0.0), as each test
// says.
// Secret-bearing fields keep their documented names, with the example values
// replaced by "redacted".

// fakeAPI serves fixed JSON bodies by path and counts the calls per path. A
// body written as "!<status> <json>" is answered with that status.
type fakeAPI struct {
	mu     sync.Mutex
	routes map[string]string
	calls  map[string]int
}

func (f *fakeAPI) count(path string) int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.calls[path]
}

func newTestRuntime(t *testing.T, routes map[string]string) (*plugin.Runtime, *fakeAPI) {
	t.Helper()
	api := &fakeAPI{routes: routes, calls: map[string]int{}}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		api.mu.Lock()
		api.calls[r.URL.Path]++
		api.mu.Unlock()
		body, ok := routes[r.URL.Path]
		if !ok {
			w.WriteHeader(http.StatusNotFound)
			_, _ = w.Write([]byte(`{"message":"Not Found"}`))
			return
		}
		if strings.HasPrefix(body, "!") {
			status, rest, _ := strings.Cut(body[1:], " ")
			code, err := strconv.Atoi(status)
			require.NoError(t, err)
			w.WriteHeader(code)
			body = rest
		}
		_, _ = w.Write([]byte(body))
	}))
	t.Cleanup(srv.Close)

	conf := &inventory.Config{
		Type:        "workos",
		Options:     map[string]string{connection.OptionAPIURL: srv.URL},
		Credentials: []*vault.Credential{vault.NewPasswordCredential("", "test-api-key")},
	}
	conn, err := connection.NewWorkosConnection(1, &inventory.Asset{Connections: []*inventory.Config{conf}}, conf)
	require.NoError(t, err)
	return plugin.NewRuntime(conn, nil, false, CreateResource, NewResource, GetData, SetData, nil), api
}

func ptr[T any](v T) *T { return &v }

// Synthetic: timestamps in the format the WorkOS API returns, plus absent and
// malformed values.
func TestParseTime(t *testing.T) {
	for _, absent := range []*string{nil, ptr("")} {
		got, err := parseTime(absent)
		require.NoError(t, err)
		assert.Nil(t, got)
	}
	_, err := parseTime(ptr("yesterday"))
	assert.ErrorIs(t, err, llx.ErrMalformedData, "a malformed timestamp is an error, never a silent null")
	got, err := parseTime(ptr("2021-06-25T19:07:33.155Z"))
	require.NoError(t, err)
	require.NotNil(t, got)
	assert.Equal(t, time.Date(2021, 6, 25, 19, 7, 33, 155000000, time.UTC), *got)
}

// Synthetic: a malformed timestamp is an error on that field only; the
// resource and its other fields still read.
func TestTimeDataMalformedIsFieldError(t *testing.T) {
	runtime, _ := newTestRuntime(t, map[string]string{
		"/webhook_endpoints": `{"data":[{"id":"we_1","endpoint_url":"https://example.com/hook","status":"enabled",
		  "events":[],"created_at":"not a time","updated_at":null}],"list_metadata":{"before":null,"after":null}}`,
	})
	root, err := rootResource(runtime)
	require.NoError(t, err)
	eps := root.GetWebhookEndpoints()
	require.NoError(t, eps.Error)
	require.Len(t, eps.Data, 1)
	ep := eps.Data[0].(*mqlWorkosWebhookEndpoint)
	assert.True(t, ep.Active.Data)
	assert.ErrorIs(t, ep.CreatedAt.Error, llx.ErrMalformedData)
	assert.True(t, ep.UpdatedAt.IsNull())
	assert.NoError(t, ep.UpdatedAt.Error)
}

// Synthetic: role assignments as the membership and directory user models
// carry them (a primary `role` and a `roles` list).
func TestRoleSlugs(t *testing.T) {
	assert.Nil(t, roleSlugs(nil, nil))
	assert.Equal(t, []string{"admin"}, roleSlugs(&connection.SlimRole{Slug: "admin"}, nil))
	assert.Equal(t, []string{"admin", "billing"},
		roleSlugs(&connection.SlimRole{Slug: "admin"}, []connection.SlimRole{{Slug: "admin"}, {Slug: "billing"}}))
	assert.Equal(t, []string{"billing", "admin"},
		roleSlugs(&connection.SlimRole{Slug: "admin"}, []connection.SlimRole{{Slug: "billing"}, {Slug: ""}}))
}

// Synthetic: from the WebhookEndpoint model in the WorkOS Go SDK.
func TestWebhookEndpoints(t *testing.T) {
	runtime, _ := newTestRuntime(t, map[string]string{"/webhook_endpoints": `{"data":[
	  {"id":"we_1","endpoint_url":"https://example.com/a","secret":"redacted","status":"enabled","events":["user.created"],"created_at":"2026-01-15T12:00:00.000Z"},
	  {"id":"we_2","endpoint_url":"http://hook-user:hook-pass@example.org:8443/b?token=redacted","secret":"redacted","status":"disabled","events":[]}
	],"list_metadata":{"after":null}}`})

	root, err := rootResource(runtime)
	require.NoError(t, err)
	eps := root.GetWebhookEndpoints()
	require.NoError(t, eps.Error)
	require.Len(t, eps.Data, 2)

	a := eps.Data[0].(*mqlWorkosWebhookEndpoint)
	assert.True(t, a.Active.Data)
	assert.Equal(t, "example.com", a.UrlHost.Data)
	assert.Equal(t, "https", a.UrlScheme.Data)
	assert.Equal(t, []any{"user.created"}, a.Events.Data)
	require.NotNil(t, a.CreatedAt.Data)

	b := eps.Data[1].(*mqlWorkosWebhookEndpoint)
	assert.False(t, b.Active.Data)
	assert.Equal(t, "disabled", b.Status.Data)
	// Credentials, path and query of the URL are never exposed.
	assert.Equal(t, "example.org:8443", b.UrlHost.Data)
	assert.Equal(t, "http", b.UrlScheme.Data)
	assert.True(t, b.UpdatedAt.IsNull())
}
