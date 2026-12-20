// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/zendesk/connection"
	"go.mondoo.com/mql/utils/syncx"
)

// fakeAPI serves canned bodies by request path and records every request.
type fakeAPI struct {
	lock     sync.Mutex
	routes   map[string]string
	requests []*http.Request
}

func (f *fakeAPI) count(path string) int {
	f.lock.Lock()
	defer f.lock.Unlock()
	n := 0
	for _, r := range f.requests {
		if r.URL.Path == path {
			n++
		}
	}
	return n
}

func (f *fakeAPI) last(path string) *http.Request {
	f.lock.Lock()
	defer f.lock.Unlock()
	for i := len(f.requests) - 1; i >= 0; i-- {
		if f.requests[i].URL.Path == path {
			return f.requests[i]
		}
	}
	return nil
}

// newTestRuntime starts a server answering routes and returns a runtime whose
// connection talks to it. An unknown path answers 404.
func newTestRuntime(t *testing.T, routes map[string]string) (*plugin.Runtime, *fakeAPI) {
	t.Helper()
	api := &fakeAPI{routes: routes}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		api.lock.Lock()
		api.requests = append(api.requests, r)
		body, ok := api.routes[r.URL.Path]
		api.lock.Unlock()
		w.Header().Set("Content-Type", "application/json")
		if !ok {
			w.WriteHeader(http.StatusNotFound)
			_, _ = io.WriteString(w, `{"error":"RecordNotFound","description":"Not found"}`)
			return
		}
		_, _ = io.WriteString(w, body)
	}))
	t.Cleanup(srv.Close)

	conn := connection.NewConnectionForEndpoint("acme", srv.URL, "Bearer test", srv.Client())
	return &plugin.Runtime{
		Connection: conn,
		Resources:  &syncx.Map[plugin.Resource]{},
	}, api
}

func testRoot(t *testing.T, runtime *plugin.Runtime) *mqlZendesk {
	t.Helper()
	root, err := zendeskRoot(runtime)
	require.NoError(t, err)
	return root
}

// Synthetic: a connection to the acme subdomain.
func TestRootSubdomain(t *testing.T) {
	runtime, _ := newTestRuntime(t, nil)
	root := testRoot(t, runtime)
	sub := root.GetSubdomain()
	require.NoError(t, sub.Error)
	assert.Equal(t, "acme", sub.Data)
}

// Synthetic: a timestamp, null, an empty string, a malformed value and an
// absent key.
func TestZTime(t *testing.T) {
	var v struct {
		A zTime `json:"a"`
		B zTime `json:"b"`
		C zTime `json:"c"`
		D zTime `json:"d"`
		E zTime `json:"e"`
	}
	require.NoError(t, json.Unmarshal([]byte(`{"a":"2012-09-25T22:50:26Z","b":null,"c":"","d":"not a time"}`), &v))
	require.NotNil(t, v.A.Time())
	assert.Equal(t, int64(1348613426), v.A.Time().Unix())
	assert.Nil(t, v.B.Time(), "null reads null, not year 1")
	assert.Nil(t, v.C.Time())
	assert.Nil(t, v.D.Time())
	assert.Nil(t, v.E.Time(), "absent reads null")
}

// Synthetic: booleans, boolean strings and an absent key.
func TestZBool(t *testing.T) {
	var v struct {
		A zBool `json:"a"`
		B zBool `json:"b"`
		C zBool `json:"c"`
		D zBool `json:"d"`
		E zBool `json:"e"`
	}
	// Synthetic: api_token_access arrives as the string "true" in
	// https://developer.zendesk.com/api-reference/ticketing/account-configuration/account_settings/
	require.NoError(t, json.Unmarshal([]byte(`{"a":true,"b":"true","c":false,"d":"false"}`), &v))
	require.NotNil(t, v.A.Ptr())
	assert.True(t, *v.A.Ptr())
	require.NotNil(t, v.B.Ptr())
	assert.True(t, *v.B.Ptr())
	require.NotNil(t, v.C.Ptr())
	assert.False(t, *v.C.Ptr())
	require.NotNil(t, v.D.Ptr())
	assert.False(t, *v.D.Ptr())
	assert.Nil(t, v.E.Ptr(), "absent reads null, not false")
}

// Synthetic: a space-separated string, a list, null and an empty string, and
// a number.
func TestZStrings(t *testing.T) {
	var v struct {
		A zStrings `json:"a"`
		B zStrings `json:"b"`
		C zStrings `json:"c"`
		D zStrings `json:"d"`
	}
	require.NoError(t, json.Unmarshal([]byte(`{"a":"127.0.0.1 127.0.0.2","b":["x","y"],"c":null,"d":""}`), &v))
	assert.Equal(t, zStrings{"127.0.0.1", "127.0.0.2"}, v.A)
	assert.Equal(t, zStrings{"x", "y"}, v.B)
	assert.Empty(t, v.C)
	assert.Empty(t, v.D)
	assert.Error(t, json.Unmarshal([]byte(`{"a":5}`), &v))
}
