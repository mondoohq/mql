// Copyright Mondoo, Inc. 2024, 2027
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"

	"github.com/openai/openai-go/v4"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
)

// Synthetic: a one-key page shaped after the Admin API reference; no live
// organization was checked.
//
// Without owner_project_access the endpoint applies its membership-based
// visibility rules and can leave out enabled keys, so the list must ask for
// every key with `any`.
func TestProjectAPIKeyPagerRequestsEveryKey(t *testing.T) {
	var query string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		assert.Equal(t, "/v1/organization/projects/proj_abc/api_keys", r.URL.Path)
		query = r.URL.Query().Get("owner_project_access")
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"object":"list","data":[{"object":"organization.project.api_key",
			"id":"key_abc","name":"ci","redacted_value":"sk-...abcd","created_at":1730419200,
			"owner_project_access":"inactive","owner":{"type":"user","user":{"id":"user-abc"}}}],
			"has_more":false}`))
	}))
	defer srv.Close()

	client := testAdminClient(srv.URL)
	iter := projectAPIKeyPager(context.Background(), &client, "proj_abc")
	require.True(t, iter.Next())
	require.NoError(t, iter.Err())

	assert.Equal(t, "any", query)
	assert.Equal(t, "key_abc", iter.Current().ID)
}

// Synthetic: owner_project_access values from the Admin API reference; no live
// organization was checked.
func TestOwnerProjectAccess(t *testing.T) {
	for _, tc := range []struct {
		name string
		json string
		want *bool
	}{
		{"active", `{"id":"key_a","owner_project_access":"active"}`, new(true)},
		{"inactive", `{"id":"key_b","owner_project_access":"inactive"}`, new(false)},
		{"absent", `{"id":"key_c"}`, nil},
		{"null", `{"id":"key_d","owner_project_access":null}`, nil},
		{"unlisted value", `{"id":"key_e","owner_project_access":"suspended"}`, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			k := decodeJSON[openai.ProjectAPIKey](t, tc.json)
			assert.Equal(t, tc.want, ownerProjectAccess(k.OwnerProjectAccess))
		})
	}
}

// Synthetic: one active and one inactive key in the shape of the SDK's
// ProjectAPIKey. The list does not ask for a status, so the set of keys it
// returns stays what it was before status was read.
func TestProjectAPIKeyStatus(t *testing.T) {
	p := &mqlOpenaiProject{MqlRuntime: newAdminRuntime(t, func(w http.ResponseWriter, r *http.Request) {
		assert.Equal(t, "/v1/organization/projects/proj_abc/api_keys", r.URL.Path)
		assert.Empty(t, r.URL.Query().Get("status"), "a status filter changes which keys are listed")
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"object":"list","data":[
			{"object":"organization.project.api_key","id":"key_on","name":"ci","redacted_value":"sk-...abcd",
			 "created_at":1730419200,"last_used_at":1730419200,"owner_project_access":"active","status":"active",
			 "owner":{"type":"service_account","service_account":{"id":"svc_1","name":"ci"}}},
			{"object":"organization.project.api_key","id":"key_off","name":"old","redacted_value":"sk-...efgh",
			 "created_at":1730419200,"last_used_at":1730419200,"owner_project_access":"active","status":"inactive",
			 "expires_at":1730505600,"owner":{"type":"service_account","service_account":{"id":"svc_1","name":"ci"}}}
		],"has_more":false}`))
	})}
	p.Id = plugin.TValue[string]{Data: "proj_abc", State: plugin.StateIsSet}

	keys, err := p.apiKeys()
	require.NoError(t, err)
	require.Len(t, keys, 2)
	assert.Equal(t, "active", keys[0].(*mqlOpenaiProjectApiKey).Status.Data)
	assert.Equal(t, "inactive", keys[1].(*mqlOpenaiProjectApiKey).Status.Data)
}

// Synthetic: two pages shaped after the Admin API reference, with active and
// archived projects mixed; no live organization was checked.
//
// The endpoint leaves out archived projects unless include_archived is set, and
// then returns them next to the active ones.
func TestArchivedProjects(t *testing.T) {
	var queries []url.Values
	r := &mqlOpenai{MqlRuntime: newAdminRuntime(t, func(w http.ResponseWriter, r *http.Request) {
		assert.Equal(t, "/v1/organization/projects", r.URL.Path)
		queries = append(queries, r.URL.Query())
		w.Header().Set("Content-Type", "application/json")
		if r.URL.Query().Get("after") == "" {
			_, _ = w.Write([]byte(`{"object":"list","data":[
				{"object":"organization.project","id":"proj_1","name":"old","created_at":1711471533,
				 "archived_at":1730419200,"status":"archived"},
				{"object":"organization.project","id":"proj_2","name":"live","created_at":1711471533,
				 "archived_at":null,"status":"active"}
			],"first_id":"proj_1","last_id":"proj_2","has_more":true}`))
			return
		}
		_, _ = w.Write([]byte(`{"object":"list","data":[
			{"object":"organization.project","id":"proj_3","name":"older","created_at":1711471533,
			 "archived_at":1730419200,"status":"archived"}
		],"first_id":"proj_3","last_id":"proj_3","has_more":false}`))
	})}

	projects, err := r.archivedProjects()
	require.NoError(t, err)

	require.Len(t, queries, 2)
	for _, q := range queries {
		assert.Equal(t, "true", q.Get("include_archived"))
	}
	assert.Equal(t, "proj_2", queries[1].Get("after"), "the cursor is the last project of the page, archived or not")

	require.Len(t, projects, 2)
	assert.Equal(t, "proj_1", projects[0].(*mqlOpenaiProject).Id.Data)
	assert.Equal(t, "archived", projects[0].(*mqlOpenaiProject).Status.Data)
	assert.Equal(t, "proj_3", projects[1].(*mqlOpenaiProject).Id.Data)
}

// Synthetic: an endpoint that ignores the cursor; no live organization showed
// this.
func TestArchivedProjectsStopsOnARepeatedPage(t *testing.T) {
	r := &mqlOpenai{MqlRuntime: newAdminRuntime(t, func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"object":"list","data":[
			{"object":"organization.project","id":"proj_1","name":"old","created_at":1711471533,
			 "archived_at":1730419200,"status":"archived"}
		],"has_more":true}`))
	})}

	projects, err := r.archivedProjects()
	require.NoError(t, err)
	assert.Len(t, projects, 1)
}

// Synthetic: a refused list; no live organization was checked. An empty list
// would read as an organization without archived projects.
func TestArchivedProjectsReportsARefusal(t *testing.T) {
	r := &mqlOpenai{MqlRuntime: newAdminRuntime(t, func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusForbidden)
	})}

	_, err := r.archivedProjects()
	assert.ErrorIs(t, err, llx.ErrForbidden)
}

// Synthetic: the list keeps its request and so its content, which is the
// active projects only.
func TestProjectsDoesNotAskForArchivedProjects(t *testing.T) {
	r := &mqlOpenai{MqlRuntime: newAdminRuntime(t, func(w http.ResponseWriter, r *http.Request) {
		assert.False(t, r.URL.Query().Has("include_archived"))
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"object":"list","data":[
			{"object":"organization.project","id":"proj_2","name":"live","created_at":1711471533,"status":"active"}
		],"has_more":false}`))
	})}

	projects, err := r.projects()
	require.NoError(t, err)
	assert.Len(t, projects, 1)
}

// Synthetic: status and archived_at combinations of the SDK's Project type,
// where both are nullable; no live organization was checked.
func TestIsArchivedProject(t *testing.T) {
	for _, tc := range []struct {
		name string
		json string
		want bool
	}{
		{"archived", `{"id":"p","status":"archived","archived_at":1730419200}`, true},
		{"archived without a time", `{"id":"p","status":"archived","archived_at":null}`, true},
		{"time without a status", `{"id":"p","status":null,"archived_at":1730419200}`, true},
		{"active", `{"id":"p","status":"active","archived_at":null}`, false},
		{"neither", `{"id":"p"}`, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.want, isArchivedProject(decodeJSON[openai.Project](t, tc.json)))
		})
	}
}

// Synthetic: a key owned by a service account in an archived project, which the
// organization project list does not contain; no live organization was checked.
func TestProjectAPIKeyServiceAccountOfArchivedProject(t *testing.T) {
	p := &mqlOpenaiProject{MqlRuntime: newAdminRuntime(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/v1/organization/projects/proj_old/api_keys":
			_, _ = w.Write([]byte(`{"object":"list","data":[
				{"object":"organization.project.api_key","id":"key_1","name":"ci","redacted_value":"sk-...abcd",
				 "created_at":1730419200,"owner":{"type":"service_account","service_account":{"id":"svc_1","name":"ci"}}}
			],"has_more":false}`))
		case "/v1/organization/projects/proj_old/service_accounts":
			_, _ = w.Write([]byte(`{"object":"list","data":[
				{"object":"organization.project.service_account","id":"svc_1","name":"ci","role":"member","created_at":1730419200}
			],"has_more":false}`))
		default:
			_, _ = w.Write([]byte(`{"object":"list","data":[],"has_more":false}`))
		}
	})}
	p.Id = plugin.TValue[string]{Data: "proj_old", State: plugin.StateIsSet}

	keys, err := p.apiKeys()
	require.NoError(t, err)
	require.Len(t, keys, 1)
	sa, err := keys[0].(*mqlOpenaiProjectApiKey).serviceAccount()
	require.NoError(t, err)
	require.NotNil(t, sa)
	assert.Equal(t, "svc_1", sa.Id.Data)
}
