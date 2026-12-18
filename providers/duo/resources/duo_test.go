// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/inventory"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers-sdk/v1/vault"
	"go.mondoo.com/mql/providers/duo/connection"
)

// fakeAccount serves testdata/account.json as an Admin API: each key is a
// request path, each value the response member of its answer. refuse maps a
// path to the status and Duo code it fails with instead. It counts requests
// per path, so the tests can check that references resolve against one read
// of each collection.
type fakeAccount struct {
	mu       sync.Mutex
	requests map[string]int
	queries  map[string]string
}

func newTestRuntime(t *testing.T, refuse map[string][2]int) (*plugin.Runtime, *fakeAccount) {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("testdata", "account.json"))
	require.NoError(t, err)
	var fixture map[string]json.RawMessage
	require.NoError(t, json.Unmarshal(raw, &fixture))

	fake := &fakeAccount{requests: map[string]int{}, queries: map[string]string{}}
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fake.mu.Lock()
		fake.requests[r.URL.Path]++
		fake.queries[r.URL.Path] = r.URL.RawQuery
		fake.mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		if refusal, ok := refuse[r.URL.Path]; ok {
			w.WriteHeader(refusal[0])
			_ = json.NewEncoder(w).Encode(map[string]any{"stat": "FAIL", "code": refusal[1], "message": "Access forbidden"})
			return
		}
		body, ok := fixture[r.URL.Path]
		if !ok {
			t.Errorf("request not in the fixture: %s", r.URL.Path)
			w.WriteHeader(http.StatusNotFound)
			_ = json.NewEncoder(w).Encode(map[string]any{"stat": "FAIL", "code": 40401, "message": "Resource not found"})
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"stat": "OK", "response": body})
	}))
	t.Cleanup(srv.Close)

	conf := &inventory.Config{
		Options: map[string]string{connection.OPTION_API_HOSTNAME: strings.TrimPrefix(srv.URL, "https://")},
		Credentials: []*vault.Credential{
			vault.NewPasswordCredential("DIXXXXXXXXXXXXXXXXXX", "test-secret"),
		},
	}
	conn, err := connection.NewDuoConnectionWithHTTPClient(1, &inventory.Asset{}, conf, srv.Client())
	require.NoError(t, err)
	return plugin.NewRuntime(conn, nil, false, CreateResource, NewResource, GetData, SetData, nil), fake
}

func (f *fakeAccount) count(path string) int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.requests[path]
}

func testRoot(t *testing.T, runtime *plugin.Runtime) *mqlDuo {
	t.Helper()
	res, err := NewResource(runtime, "duo", map[string]*llx.RawData{})
	require.NoError(t, err)
	return res.(*mqlDuo)
}

func byField[T any](t *testing.T, list []any, field func(T) string, want string) T {
	t.Helper()
	for _, item := range list {
		if v, ok := item.(T); ok && field(v) == want {
			return v
		}
	}
	var zero T
	t.Fatalf("no entry %q", want)
	return zero
}

// Synthetic: an index finds every keyed item, skips empty keys, and keeps the
// first of two items with the same key.
func TestBuildIndex(t *testing.T) {
	items := []apiGroup{{GroupID: "g1", Name: "a"}, {GroupID: "", Name: "b"}, {GroupID: "g2", Name: "c"}, {GroupID: "g1", Name: "d"}}
	ix := buildIndex(items, func(g apiGroup) string { return g.GroupID })
	g, ok := ix.get("g1")
	require.True(t, ok)
	assert.Equal(t, "a", g.Name)
	g, ok = ix.get("g2")
	require.True(t, ok)
	assert.Equal(t, "c", g.Name)
	_, ok = ix.get("")
	assert.False(t, ok)
	_, ok = ix.get("g3")
	assert.False(t, ok)
}

// Synthetic: a multi-index lists every item of a key once, in list order,
// even when an item names the key twice.
func TestBuildMultiIndex(t *testing.T) {
	users := []apiUser{
		{UserID: "u1", Groups: []apiIDRef{{GroupID: "g1"}, {GroupID: "g2"}}},
		{UserID: "u2", Groups: []apiIDRef{{GroupID: "g1"}, {GroupID: "g1"}}},
		{UserID: "u3"},
	}
	ix := buildMultiIndex(users, func(u apiUser) []string {
		return refIDs(u.Groups, func(r apiIDRef) string { return r.GroupID })
	})
	ids := func(us []apiUser) []string {
		out := []string{}
		for _, u := range us {
			out = append(out, u.UserID)
		}
		return out
	}
	assert.Equal(t, []string{"u1", "u2"}, ids(ix.get("g1")))
	assert.Equal(t, []string{"u1"}, ids(ix.get("g2")))
	assert.Empty(t, ix.get("g3"))
}

// Synthetic: an index is built once per connection, over the one read of its
// list.
func TestIndexesAreCached(t *testing.T) {
	runtime, fake := newTestRuntime(t, nil)
	a, err := usersByID(runtime)
	require.NoError(t, err)
	b, err := usersByID(runtime)
	require.NoError(t, err)
	assert.Same(t, a, b)
	_, err = usersByGroup(runtime)
	require.NoError(t, err)
	assert.Equal(t, 1, fake.count("/admin/v1/users"))
}

// Synthetic: from https://duo.com/docs/adminapi (users document a maximum
// limit of 300, groups and policies 100, integrations 300).
func TestPageLimitPerEndpoint(t *testing.T) {
	runtime, fake := newTestRuntime(t, nil)
	root := testRoot(t, runtime)
	require.NoError(t, root.GetUsers().Error)
	require.NoError(t, root.GetGroups().Error)
	require.NoError(t, root.GetPhones().Error)
	assert.Contains(t, fake.queries[endpointUsers], "limit=300")
	assert.Contains(t, fake.queries[endpointGroups], "limit=100")
	assert.Contains(t, fake.queries[endpointPhones], "limit=500")
}
