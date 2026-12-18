// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/hashicorp/nomad/api"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/providers-sdk/v1/inventory"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers-sdk/v1/vault"
	"go.mondoo.com/mql/providers/nomad/connection"
)

// fakeNomad serves the fixtures of testdata/ the way a Nomad agent answers
// its HTTP API. See testdata/README.md for the documentation each fixture
// follows. Routes can be overridden per test.
type fakeNomad struct {
	t        *testing.T
	srv      *httptest.Server
	mu       sync.Mutex
	hits     map[string]int
	override map[string]func(w http.ResponseWriter, r *http.Request)
}

var fixtureRoutes = map[string]string{
	"/v1/agent/self":        "agent-self.json",
	"/v1/agent/members":     "agent-members.json",
	"/v1/acl/policies":      "acl-policies.json",
	"/v1/acl/roles":         "acl-roles.json",
	"/v1/acl/auth-methods":  "acl-auth-methods.json",
	"/v1/acl/binding-rules": "acl-binding-rules.json",
	"/v1/namespaces":        "namespaces.json",
	"/v1/node/pools":        "node-pools.json",
	"/v1/jobs":              "jobs.json",
	"/v1/nodes":             "nodes.json",
	"/v1/sentinel/policies": "sentinel-policies.json",
}

// prefixRoutes map /v1/<prefix><name> to testdata/<file prefix><name>.json.
var prefixRoutes = map[string]string{
	"/v1/acl/policy/":       "acl-policy-",
	"/v1/acl/auth-method/":  "acl-auth-method-",
	"/v1/acl/binding-rule/": "acl-binding-rule-",
	"/v1/job/":              "job-",
	"/v1/node/":             "node-",
	"/v1/sentinel/policy/":  "sentinel-policy-",
}

func newFakeNomad(t *testing.T) *fakeNomad {
	f := &fakeNomad{t: t, hits: map[string]int{}, override: map[string]func(http.ResponseWriter, *http.Request){}}
	f.srv = httptest.NewServer(http.HandlerFunc(f.serve))
	t.Cleanup(f.srv.Close)
	return f
}

func (f *fakeNomad) serve(w http.ResponseWriter, r *http.Request) {
	// Every answer of a Nomad agent carries these headers; the SDK reads them.
	w.Header().Set("X-Nomad-Index", "1")
	w.Header().Set("X-Nomad-LastContact", "0")
	w.Header().Set("X-Nomad-KnownLeader", "true")
	f.mu.Lock()
	f.hits[r.URL.Path]++
	h := f.override[r.URL.Path]
	f.mu.Unlock()
	if h != nil {
		h(w, r)
		return
	}
	switch r.URL.Path {
	case "/v1/regions":
		_, _ = w.Write([]byte(`["eu","global"]`))
		return
	case "/v1/acl/token/self":
		_, _ = w.Write([]byte(`{"AccessorID":"1b5c9f7e-0000-4000-8000-000000000001","Type":"management"}`))
		return
	case "/v1/acl/tokens":
		// Two pages, as Nomad pages with per_page and X-Nomad-NextToken.
		if r.URL.Query().Get("next_token") == "" {
			w.Header().Set("X-Nomad-NextToken", "1b5c9f7e-0000-4000-8000-000000000002")
			f.file(w, "acl-tokens-page1.json")
		} else {
			f.file(w, "acl-tokens-page2.json")
		}
		return
	}
	if r.URL.Path == "/v1/jobs" && r.URL.Query().Get("meta") != "true" {
		// Nomad leaves the job metadata out of the list unless asked for
		// with meta=true; the fake refuses the list so a test notices.
		http.Error(w, "fake: list jobs without meta=true", http.StatusBadRequest)
		return
	}
	if file, ok := fixtureRoutes[r.URL.Path]; ok {
		f.file(w, file)
		return
	}
	for prefix, filePrefix := range prefixRoutes {
		if name, ok := strings.CutPrefix(r.URL.Path, prefix); ok {
			f.file(w, filePrefix+strings.ReplaceAll(name, "/", "_")+".json")
			return
		}
	}
	http.NotFound(w, r)
}

func (f *fakeNomad) file(w http.ResponseWriter, name string) {
	data, err := os.ReadFile(filepath.Join("testdata", name))
	if err != nil {
		http.Error(w, "not found", http.StatusNotFound)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_, _ = w.Write(data)
}

func (f *fakeNomad) hitCount(path string) int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.hits[path]
}

func (f *fakeNomad) respond(path string, status int, body string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.override[path] = func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(status)
		_, _ = w.Write([]byte(body))
	}
}

func (f *fakeNomad) runtime(options map[string]string) *plugin.Runtime {
	f.t.Helper()
	for _, k := range []string{connection.EnvAddress, connection.EnvToken, connection.EnvRegion, connection.EnvNamespace} {
		f.t.Setenv(k, "")
	}
	opts := map[string]string{connection.OptionAddress: f.srv.URL}
	for k, v := range options {
		opts[k] = v
	}
	conf := &inventory.Config{
		Options:     opts,
		Credentials: []*vault.Credential{vault.NewPasswordCredential("", "test-token")},
	}
	conn, err := connection.NewNomadConnection(1, &inventory.Asset{}, conf)
	require.NoError(f.t, err)
	return plugin.NewRuntime(conn, nil, false, CreateResource, NewResource, GetData, SetData, nil)
}

func testRoot(t *testing.T, f *fakeNomad) *mqlNomad {
	t.Helper()
	root, err := rootNomad(f.runtime(nil))
	require.NoError(t, err)
	return root
}

func TestRootFields(t *testing.T) {
	f := newFakeNomad(t)
	root := testRoot(t, f)

	assert.Equal(t, f.srv.URL, root.GetAddress().Data)
	// Synthetic: the agent's own region when the connection names none.
	assert.Equal(t, "global", root.GetRegion().Data)
	regions := root.GetRegions()
	require.NoError(t, regions.Error)
	assert.Equal(t, []any{"eu", "global"}, regions.Data)

	rt := f.runtime(map[string]string{connection.OptionRegion: "eu"})
	r2, err := rootNomad(rt)
	require.NoError(t, err)
	assert.Equal(t, "eu", r2.GetRegion().Data, "the region of the connection wins")
}

// Synthetic: a cursor that repeats stops the walk with an error instead of
// looping, and pages are joined in order.
func TestPaginate(t *testing.T) {
	calls := 0
	got, err := paginate(api.QueryOptions{}, func(q *api.QueryOptions) ([]int, *api.QueryMeta, error) {
		calls++
		assert.Equal(t, int32(perPage), q.PerPage)
		switch q.NextToken {
		case "":
			return []int{1, 2}, &api.QueryMeta{NextToken: "a"}, nil
		case "a":
			return []int{3}, &api.QueryMeta{NextToken: "b"}, nil
		default:
			return []int{4}, &api.QueryMeta{}, nil
		}
	})
	require.NoError(t, err)
	assert.Equal(t, []int{1, 2, 3, 4}, got)
	assert.Equal(t, 3, calls)

	_, err = paginate(api.QueryOptions{}, func(q *api.QueryOptions) ([]int, *api.QueryMeta, error) {
		return []int{1}, &api.QueryMeta{NextToken: "stuck"}, nil
	})
	assert.ErrorContains(t, err, "same page token")
}

func TestTimeHelpers(t *testing.T) {
	assert.Nil(t, timePtr(time.Time{}), "an unset time is null, not year 1")
	assert.Nil(t, nanosTime(0))
	// Synthetic: SubmitTime of jobs.json, 2025-12-01T10:00:00Z.
	got := nanosTime(1764583200000000000)
	require.NotNil(t, got)
	assert.Equal(t, time.Date(2025, 12, 1, 10, 0, 0, 0, time.UTC), *got)
	assert.Equal(t, int64(3600), seconds(time.Hour))
}
