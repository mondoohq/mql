// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package mistralai

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strconv"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// pagedServer serves File objects split into pages. It optionally sets
// has_more and/or total on the envelope so each pagination-termination path can
// be exercised independently. perPage controls how many items a single page
// returns, which lets us simulate a server that caps page_size below the
// requested value.
type pagedServer struct {
	total       int  // total items available
	perPage     int  // items returned per page (server-side cap)
	sendHasMore bool // include has_more in the envelope
	sendTotal   bool // include total in the envelope
	requests    int  // number of pages actually requested
}

func (s *pagedServer) handler(t *testing.T) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		s.requests++
		require.Equal(t, "Bearer test-token", r.Header.Get("Authorization"))

		page, err := strconv.Atoi(r.URL.Query().Get("page"))
		require.NoError(t, err)

		start := page * s.perPage
		data := []File{}
		for i := start; i < start+s.perPage && i < s.total; i++ {
			data = append(data, File{ID: fmt.Sprintf("file-%d", i)})
		}

		env := map[string]any{"object": "list", "data": data}
		if s.sendTotal {
			env["total"] = s.total
		}
		if s.sendHasMore {
			env["has_more"] = start+len(data) < s.total
		}
		w.Header().Set("Content-Type", "application/json")
		require.NoError(t, json.NewEncoder(w).Encode(env))
	}
}

func newTestClient(t *testing.T, h http.Handler) *Client {
	srv := httptest.NewServer(h)
	t.Cleanup(srv.Close)
	return NewClient("test-token", WithBaseURL(srv.URL))
}

func TestListPaged(t *testing.T) {
	tests := []struct {
		name        string
		total       int
		perPage     int
		sendHasMore bool
		sendTotal   bool
		wantItems   int
		wantPages   int
	}{
		{
			name:  "has_more drives multi-page collection",
			total: 230, perPage: defaultPageSize,
			sendHasMore: true, sendTotal: false,
			wantItems: 230, wantPages: 3,
		},
		{
			name:  "total drives multi-page collection when has_more absent",
			total: 230, perPage: defaultPageSize,
			sendTotal: true,
			wantItems: 230, wantPages: 3,
		},
		{
			name:  "short page terminates when no metadata present",
			total: 40, perPage: defaultPageSize,
			wantItems: 40, wantPages: 1,
		},
		{
			name:  "full page then empty page terminates without metadata",
			total: defaultPageSize, perPage: defaultPageSize,
			wantItems: defaultPageSize, wantPages: 2,
		},
		{
			// A server that caps page_size below the request must NOT be cut
			// short by the short-page heuristic while total is authoritative.
			name:  "server-side page_size cap does not truncate when total is present",
			total: 120, perPage: 50,
			sendTotal: true,
			wantItems: 120, wantPages: 3,
		},
		{
			name:  "empty result set",
			total: 0, perPage: defaultPageSize,
			sendTotal: true,
			wantItems: 0, wantPages: 1,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			srv := &pagedServer{
				total: tc.total, perPage: tc.perPage,
				sendHasMore: tc.sendHasMore, sendTotal: tc.sendTotal,
			}
			c := newTestClient(t, srv.handler(t))

			files, err := c.ListFiles(context.Background())
			require.NoError(t, err)
			assert.Len(t, files, tc.wantItems)
			assert.Equal(t, tc.wantPages, srv.requests, "page request count")

			// IDs must be contiguous and de-duplicated across pages.
			for i, f := range files {
				assert.Equal(t, fmt.Sprintf("file-%d", i), f.ID)
			}
		})
	}
}

func TestListPaged_ErrorPropagates(t *testing.T) {
	c := newTestClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
		_, _ = w.Write([]byte(`{"message":"boom"}`))
	}))

	_, err := c.ListFiles(context.Background())
	require.Error(t, err)
	assert.Contains(t, err.Error(), "boom")
}

func TestRequest_DetailStyleErrorSurfaces(t *testing.T) {
	// A 422 validation error uses "detail", not "message". The old code left
	// the surfaced error empty; it must now carry the detail payload.
	c := newTestClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusUnprocessableEntity)
		_, _ = w.Write([]byte(`{"detail":"page_size too large"}`))
	}))

	_, err := c.ListModels(context.Background())
	require.Error(t, err)
	assert.Equal(t, "page_size too large", err.Error())

	var apiErr *APIError
	require.ErrorAs(t, err, &apiErr)
	assert.Equal(t, http.StatusUnprocessableEntity, apiErr.StatusCode)
}

func TestRequest_NonJSONErrorBody(t *testing.T) {
	c := newTestClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusBadGateway)
		_, _ = w.Write([]byte("upstream unavailable"))
	}))

	_, err := c.ListModels(context.Background())
	require.Error(t, err)
	assert.Contains(t, err.Error(), "502")
	assert.Contains(t, err.Error(), "upstream unavailable")
}

func TestAPIErrorError(t *testing.T) {
	tests := []struct {
		name string
		err  APIError
		want string
	}{
		{"message wins", APIError{Message: "nope", StatusCode: 400}, "nope"},
		{"detail string", APIError{Detail: json.RawMessage(`"bad field"`), StatusCode: 422}, "bad field"},
		{"detail array raw", APIError{Detail: json.RawMessage(`[{"msg":"x"}]`), StatusCode: 422}, `[{"msg":"x"}]`},
		{"status fallback", APIError{StatusCode: 500}, "mistral API error (status 500)"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.want, tc.err.Error())
		})
	}
}

func TestIsAccessDenied(t *testing.T) {
	assert.True(t, IsAccessDenied(&APIError{StatusCode: 401}))
	assert.True(t, IsAccessDenied(&APIError{StatusCode: 403}))
	assert.False(t, IsAccessDenied(&APIError{StatusCode: 500}))
	assert.False(t, IsAccessDenied(fmt.Errorf("plain error")))
	assert.False(t, IsAccessDenied(nil))
}

// cursorServer serves Connector objects one page at a time, keyed by an opaque
// cursor. stuck makes it hand back the cursor it was given, which a walk with
// no repeat guard would follow forever; after failAfter requests it returns a
// 500 so such a walk fails fast rather than hanging the suite.
type cursorServer struct {
	total     int
	perPage   int
	stuck     bool
	failAfter int
	requests  int
	cursors   []string // cursor received on each request, "" on the first
}

func (s *cursorServer) handler(t *testing.T) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		s.requests++
		require.Equal(t, "Bearer test-token", r.Header.Get("Authorization"))

		cursor := r.URL.Query().Get("cursor")
		s.cursors = append(s.cursors, cursor)

		if s.failAfter > 0 && s.requests > s.failAfter {
			w.WriteHeader(http.StatusInternalServerError)
			_, _ = w.Write([]byte(`{"message":"walk did not terminate"}`))
			return
		}

		start := 0
		if cursor != "" && !s.stuck {
			var err error
			start, err = strconv.Atoi(cursor)
			require.NoError(t, err)
		}

		items := []Connector{}
		for i := start; i < start+s.perPage && i < s.total; i++ {
			items = append(items, Connector{ID: fmt.Sprintf("conn-%d", i)})
		}

		env := map[string]any{"items": items}
		next := start + len(items)
		switch {
		case s.stuck:
			env["pagination"] = map[string]any{"page_size": s.perPage, "next_cursor": "same-cursor-every-time"}
		case next < s.total:
			env["pagination"] = map[string]any{"page_size": s.perPage, "next_cursor": strconv.Itoa(next)}
		default:
			env["pagination"] = map[string]any{"page_size": s.perPage, "next_cursor": nil}
		}

		w.Header().Set("Content-Type", "application/json")
		require.NoError(t, json.NewEncoder(w).Encode(env))
	}
}

func TestListConnectors_FollowsCursorToTheEnd(t *testing.T) {
	srv := &cursorServer{total: 7, perPage: 3}
	c := newTestClient(t, srv.handler(t))

	connectors, err := c.ListConnectors(context.Background())
	require.NoError(t, err)

	require.Len(t, connectors, 7, "every page must be collected")
	for i, conn := range connectors {
		assert.Equal(t, fmt.Sprintf("conn-%d", i), conn.ID)
	}
	assert.Equal(t, 3, srv.requests)
	// The cursor the server handed back must be the one sent on the next
	// request; dropping it re-reads page one instead of advancing.
	assert.Equal(t, []string{"", "3", "6"}, srv.cursors)
}

func TestListConnectors_SinglePageStopsAtNullCursor(t *testing.T) {
	srv := &cursorServer{total: 2, perPage: 100}
	c := newTestClient(t, srv.handler(t))

	connectors, err := c.ListConnectors(context.Background())
	require.NoError(t, err)
	assert.Len(t, connectors, 2)
	assert.Equal(t, 1, srv.requests, "a null next_cursor ends the walk")
}

func TestListConnectors_RepeatedCursorTerminates(t *testing.T) {
	srv := &cursorServer{total: 50, perPage: 2, stuck: true, failAfter: 6}
	c := newTestClient(t, srv.handler(t))

	connectors, err := c.ListConnectors(context.Background())
	require.NoError(t, err, "the walk must stop on a repeated cursor")
	assert.Len(t, connectors, 4, "the two pages read before the repeat are kept")
	assert.Equal(t, 2, srv.requests)
}

// connectorPayload is one connector as the API reports it, including the
// credential-shaped material the provider must not decode.
const connectorPayload = `{
  "items": [
    {
      "id": "0199a1b2-c3d4-7e8f-9012-3456789abcde",
      "name": "internal_tickets",
      "title": "Internal Tickets",
      "description": "Reads the ticket tracker",
      "server": "https://mcp.example.invalid/mcp",
      "protocol": "mcp",
      "visibility": "shared_org",
      "owner_type": "workspace",
      "owner_id": "11111111-2222-3333-4444-555555555555",
      "private_tool_execution": true,
      "created_at": "2026-03-04T05:06:07Z",
      "modified_at": "2026-04-05T06:07:08Z",
      "supported_auth_methods": [
        {
          "method_type": "bearer",
          "has_default_credentials": true,
          "headers": [{"name": "Authorization", "is_required": true, "is_secret": true}],
          "global_headers": {
            "Authorization": {"is_secret": true, "value": "header-value-must-not-be-decoded"}
          }
        },
        {"method_type": "oauth2", "has_default_credentials": false}
      ],
      "connection_credentials": [
        {"name": "default", "authentication_type": "bearer", "scope": "workspace"}
      ]
    }
  ],
  "pagination": {"page_size": 100, "next_cursor": null}
}`

func staticJSONClient(t *testing.T, body string) *Client {
	return newTestClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(body))
	}))
}

func TestListConnectors_DecodesEveryModeledField(t *testing.T) {
	c := staticJSONClient(t, connectorPayload)

	connectors, err := c.ListConnectors(context.Background())
	require.NoError(t, err)
	require.Len(t, connectors, 1)
	got := connectors[0]

	assert.Equal(t, "0199a1b2-c3d4-7e8f-9012-3456789abcde", got.ID)
	assert.Equal(t, "internal_tickets", got.Name)
	assert.Equal(t, "Reads the ticket tracker", got.Description)
	require.NotNil(t, got.Server)
	assert.Equal(t, "https://mcp.example.invalid/mcp", *got.Server)
	assert.Equal(t, "mcp", got.Protocol)
	// A mistyped visibility tag reads empty here, which is how a shared_org
	// connector would silently stop matching a policy.
	assert.Equal(t, "shared_org", got.Visibility)
	assert.Equal(t, "workspace", got.OwnerType)
	assert.True(t, got.PrivateToolExecution)
	assert.Equal(t, []string{"bearer", "oauth2"}, got.AuthMethodNames())

	require.NotNil(t, got.CreatedAt)
	assert.Equal(t, time.Date(2026, 3, 4, 5, 6, 7, 0, time.UTC), got.CreatedAt.UTC())
	require.NotNil(t, got.ModifiedAt)
	assert.Equal(t, time.Date(2026, 4, 5, 6, 7, 8, 0, time.UTC), got.ModifiedAt.UTC())
}

func TestListConnectors_DoesNotDecodeAuthMaterial(t *testing.T) {
	c := staticJSONClient(t, connectorPayload)

	connectors, err := c.ListConnectors(context.Background())
	require.NoError(t, err)
	require.Len(t, connectors, 1)

	// Re-encoding the decoded struct shows everything the provider retained.
	// Adding a headers or connection_credentials field to Connector or to
	// ConnectorAuthMethod fails this.
	encoded, err := json.Marshal(connectors[0])
	require.NoError(t, err)
	assert.NotContains(t, string(encoded), "header-value-must-not-be-decoded")
	assert.NotContains(t, string(encoded), "global_headers")
	assert.NotContains(t, string(encoded), "connection_credentials")
	assert.Contains(t, string(encoded), "bearer", "the method name itself is kept")
}

func TestListConnectors_MissingOptionalFieldsAreNull(t *testing.T) {
	c := staticJSONClient(t, `{"items":[{"id":"c1","name":"n","description":"","owner_type":"user",`+
		`"visibility":"private","private_tool_execution":false,"server":null,"supported_auth_methods":null}],`+
		`"pagination":{"page_size":100}}`)

	connectors, err := c.ListConnectors(context.Background())
	require.NoError(t, err)
	require.Len(t, connectors, 1)

	assert.Nil(t, connectors[0].Server, "an absent server URL stays null")
	assert.Nil(t, connectors[0].CreatedAt, "an absent timestamp stays null, not year 1")
	assert.Empty(t, connectors[0].AuthMethodNames())
}

func TestAuthMethodNames_SkipsUnnamedMethods(t *testing.T) {
	c := Connector{SupportedAuthMethods: []ConnectorAuthMethod{
		{MethodType: "oauth2"}, {MethodType: ""}, {MethodType: "none"},
	}}
	assert.Equal(t, []string{"oauth2", "none"}, c.AuthMethodNames())
}

// tokenServer serves objects carrying only an id, paged by an opaque
// continuation token. Ids are "<prefix>-<n>", prefix defaulting to "lib".
type tokenServer struct {
	total     int
	perPage   int
	stuck     bool
	failAfter int
	prefix    string
	requests  int
	tokens    []string
	paths     []string
}

func (s *tokenServer) handler(t *testing.T) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		s.requests++
		token := r.URL.Query().Get("page_token")
		s.tokens = append(s.tokens, token)
		s.paths = append(s.paths, r.URL.Path)

		if s.failAfter > 0 && s.requests > s.failAfter {
			w.WriteHeader(http.StatusInternalServerError)
			_, _ = w.Write([]byte(`{"message":"walk did not terminate"}`))
			return
		}

		start := 0
		if token != "" && !s.stuck {
			var err error
			start, err = strconv.Atoi(token)
			require.NoError(t, err)
		}

		prefix := s.prefix
		if prefix == "" {
			prefix = "lib"
		}
		data := []map[string]any{}
		for i := start; i < start+s.perPage && i < s.total; i++ {
			data = append(data, map[string]any{"id": fmt.Sprintf("%s-%d", prefix, i)})
		}

		env := map[string]any{"data": data}
		next := start + len(data)
		switch {
		case s.stuck:
			env["next_page_token"] = "same-token-every-time"
		case next < s.total:
			env["next_page_token"] = strconv.Itoa(next)
		default:
			env["next_page_token"] = nil
		}

		w.Header().Set("Content-Type", "application/json")
		require.NoError(t, json.NewEncoder(w).Encode(env))
	}
}

func TestListLibraries_FollowsPageToken(t *testing.T) {
	srv := &tokenServer{total: 5, perPage: 2}
	c := newTestClient(t, srv.handler(t))

	libraries, err := c.ListLibraries(context.Background())
	require.NoError(t, err)

	require.Len(t, libraries, 5)
	for i, l := range libraries {
		assert.Equal(t, fmt.Sprintf("lib-%d", i), l.ID)
	}
	assert.Equal(t, 3, srv.requests)
	assert.Equal(t, []string{"", "2", "4"}, srv.tokens)
}

func TestListLibraries_RepeatedTokenTerminates(t *testing.T) {
	srv := &tokenServer{total: 50, perPage: 2, stuck: true, failAfter: 6}
	c := newTestClient(t, srv.handler(t))

	libraries, err := c.ListLibraries(context.Background())
	require.NoError(t, err, "the walk must stop on a repeated page token")
	assert.Len(t, libraries, 4)
	assert.Equal(t, 2, srv.requests)
}

func TestListLibraries_DecodesEveryModeledField(t *testing.T) {
	c := staticJSONClient(t, `{"data":[{
		"id":"0199aaaa-bbbb-7ccc-8ddd-eeeeeeeeeeee",
		"name":"Company handbook",
		"description":"Onboarding material",
		"created_at":"2026-01-02T03:04:05Z",
		"updated_at":"2026-02-03T04:05:06Z",
		"owner_id":"99999999-8888-7777-6666-555555555555",
		"owner_type":"Workspace",
		"total_size":1048576,
		"nb_documents":42,
		"chunk_size":null
	}],"next_page_token":null}`)

	libraries, err := c.ListLibraries(context.Background())
	require.NoError(t, err)
	require.Len(t, libraries, 1)
	got := libraries[0]

	assert.Equal(t, "0199aaaa-bbbb-7ccc-8ddd-eeeeeeeeeeee", got.ID)
	assert.Equal(t, "Company handbook", got.Name)
	require.NotNil(t, got.Description)
	assert.Equal(t, "Onboarding material", *got.Description)
	assert.Equal(t, "Workspace", got.OwnerType)
	require.NotNil(t, got.OwnerID)
	assert.Equal(t, "99999999-8888-7777-6666-555555555555", *got.OwnerID)
	// nb_documents and total_size are what a corpus-size policy reads; swapped
	// or mistyped tags read zero on a library that holds documents.
	assert.Equal(t, int64(42), got.NbDocuments)
	assert.Equal(t, int64(1048576), got.TotalSize)
	require.NotNil(t, got.CreatedAt)
	assert.Equal(t, time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC), got.CreatedAt.UTC())
	require.NotNil(t, got.UpdatedAt)
	assert.Equal(t, time.Date(2026, 2, 3, 4, 5, 6, 0, time.UTC), got.UpdatedAt.UTC())
}

func TestListLibraries_MissingOptionalFieldsAreNull(t *testing.T) {
	c := staticJSONClient(t, `{"data":[{"id":"l1","name":"n","owner_type":"User",`+
		`"owner_id":null,"description":null,"total_size":0,"nb_documents":0}]}`)

	libraries, err := c.ListLibraries(context.Background())
	require.NoError(t, err)
	require.Len(t, libraries, 1)

	assert.Nil(t, libraries[0].Description)
	assert.Nil(t, libraries[0].OwnerID)
	assert.Nil(t, libraries[0].CreatedAt, "an absent timestamp stays null, not year 1")
}

func TestListLibraryAccesses(t *testing.T) {
	var gotPath string
	c := newTestClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotPath = r.URL.EscapedPath()
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"data":[
			{"library_id":"lib-1","org_id":"org-1","role":"Editor","share_with_type":"User",
			 "share_with_uuid":"11111111-1111-1111-1111-111111111111"},
			{"library_id":"lib-1","org_id":"org-1","role":"Viewer","share_with_type":"Org",
			 "share_with_uuid":null}
		]}`))
	}))

	accesses, err := c.ListLibraryAccesses(context.Background(), "lib/1")
	require.NoError(t, err)
	assert.Equal(t, "/v1/libraries/lib%2F1/share", gotPath, "the library id is path-escaped")

	require.Len(t, accesses, 2)
	assert.Equal(t, "Editor", accesses[0].Role)
	assert.Equal(t, "User", accesses[0].ShareWithType)
	require.NotNil(t, accesses[0].ShareWithUUID)
	assert.Equal(t, "11111111-1111-1111-1111-111111111111", *accesses[0].ShareWithUUID)

	assert.Equal(t, "Org", accesses[1].ShareWithType)
	assert.Equal(t, "Viewer", accesses[1].Role)
	assert.Nil(t, accesses[1].ShareWithUUID, "an org-wide share names no single entity")
}

func TestListBatchJobs_DecodesErrorsAndMetadata(t *testing.T) {
	c := staticJSONClient(t, `{"object":"list","has_more":false,"data":[{
		"id":"batch-1","status":"FAILED","endpoint":"/v1/chat/completions",
		"total_requests":10,"failed_requests":4,
		"errors":[{"message":"rate limit exceeded","count":3},{"message":"content filtered"}],
		"metadata":{"team":"platform","ticket":"OPS-1"}
	}]}`)

	jobs, err := c.ListBatchJobs(context.Background())
	require.NoError(t, err)
	require.Len(t, jobs, 1)

	require.Len(t, jobs[0].Errors, 2)
	assert.Equal(t, "rate limit exceeded", jobs[0].Errors[0].Message)
	assert.Equal(t, 3, jobs[0].Errors[0].Count)
	assert.Equal(t, "content filtered", jobs[0].Errors[1].Message)
	assert.Equal(t, map[string]string{"team": "platform", "ticket": "OPS-1"}, jobs[0].Metadata)
}

func TestListFineTuningJobs_DecodesIntegrations(t *testing.T) {
	c := staticJSONClient(t, `{"object":"list","has_more":false,"data":[{
		"id":"ft-1","status":"SUCCESS","model":"open-mistral-7b",
		"integrations":[
			{"type":"wandb","project":"finetunes","name":"tracker","run_name":"run-7",
			 "url":"https://wandb.example.invalid/finetunes/run-7"},
			{"type":"wandb","project":"finetunes","run_name":null,"url":null}
		]
	}]}`)

	jobs, err := c.ListFineTuningJobs(context.Background())
	require.NoError(t, err)
	require.Len(t, jobs, 1)
	require.Len(t, jobs[0].Integrations, 2)

	first := jobs[0].Integrations[0]
	assert.Equal(t, "wandb", first.Type)
	assert.Equal(t, "finetunes", first.Project)
	require.NotNil(t, first.RunName)
	assert.Equal(t, "run-7", *first.RunName)
	require.NotNil(t, first.URL)
	assert.Equal(t, "https://wandb.example.invalid/finetunes/run-7", *first.URL)

	assert.Nil(t, jobs[0].Integrations[1].RunName, "an absent run name stays null")
	assert.Nil(t, jobs[0].Integrations[1].URL)
}

func TestListConnectors_AccessDeniedIsClassified(t *testing.T) {
	c := newTestClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusForbidden)
		_, _ = w.Write([]byte(`{"message":"not permitted"}`))
	}))

	_, err := c.ListConnectors(context.Background())
	require.Error(t, err)
	assert.True(t, IsAccessDenied(err), "a 403 on connectors must read as not permitted")
}

// Synthetic: three-page token walk; no live account was checked.
func TestListAgents_FollowsPageToken(t *testing.T) {
	srv := &tokenServer{total: 5, perPage: 2, prefix: "ag"}
	c := newTestClient(t, srv.handler(t))

	agents, err := c.ListAgents(context.Background())
	require.NoError(t, err)

	require.Len(t, agents, 5)
	for i, a := range agents {
		assert.Equal(t, fmt.Sprintf("ag-%d", i), a.ID)
	}
	assert.Equal(t, []string{"", "2", "4"}, srv.tokens)
	// The offset-paginated /v1/agents listing is deprecated; the walk must use
	// the token-paginated one.
	assert.Equal(t, []string{"/v1/agents/pages", "/v1/agents/pages", "/v1/agents/pages"}, srv.paths)
}

// Synthetic: server that hands back the same token forever; no live account was checked.
func TestListAgents_RepeatedTokenTerminates(t *testing.T) {
	srv := &tokenServer{total: 50, perPage: 2, stuck: true, failAfter: 6, prefix: "ag"}
	c := newTestClient(t, srv.handler(t))

	agents, err := c.ListAgents(context.Background())
	require.NoError(t, err, "the walk must stop on a repeated page token")
	assert.Len(t, agents, 4)
	assert.Equal(t, 2, srv.requests)
}

// Synthetic: payload shaped after the Agent schema in the public OpenAPI spec; no live account was checked.
const agentPayload = `{
  "object": "list",
  "data": [
    {
      "id": "ag_0001",
      "object": "agent",
      "name": "support-triage",
      "description": "Routes tickets",
      "version": 3,
      "versions": [1, 2, 3],
      "model": "mistral-medium-latest",
      "instructions": "Be brief.",
      "deployment_chat": false,
      "source": "api",
      "tools": [
        {"type": "function", "function": {"name": "lookup_ticket", "parameters": {"type": "object"}}},
        {"type": "document_library", "library_ids": ["lib-a", "lib-b"]},
        {"type": "connector", "connector_id": "conn-1",
         "authorization": {"type": "api-key", "value": "api-key-must-not-be-decoded"},
         "tool_configuration": {"requires_confirmation": ["create_issue"], "include": ["create_issue", "search"], "exclude": ["delete_repo"]}},
        {"type": "document_library", "library_ids": ["lib-b"]},
        {"type": "web_search"}
      ],
      "guardrails": [{"block_on_error": true}, {"block_on_error": true}],
      "handoffs": ["ag_0002"],
      "created_at": "2026-03-04T05:06:07Z",
      "updated_at": "2026-04-05T06:07:08Z"
    }
  ],
  "next_page_token": null
}`

func TestListAgents_DecodesEveryModeledField(t *testing.T) {
	c := staticJSONClient(t, agentPayload)

	agents, err := c.ListAgents(context.Background())
	require.NoError(t, err)
	require.Len(t, agents, 1)
	got := agents[0]

	assert.Equal(t, "ag_0001", got.ID)
	assert.Equal(t, "support-triage", got.Name)
	require.NotNil(t, got.Description)
	assert.Equal(t, "Routes tickets", *got.Description)
	assert.Equal(t, int64(3), got.Version)
	assert.Equal(t, "mistral-medium-latest", got.Model)
	require.NotNil(t, got.Instructions)
	assert.Equal(t, "Be brief.", *got.Instructions)
	assert.Equal(t, []string{"ag_0002"}, got.Handoffs)

	require.Len(t, got.Tools, 5)
	assert.Equal(t, "function", got.Tools[0].Type)
	require.NotNil(t, got.Tools[0].Function)
	assert.Equal(t, "lookup_ticket", got.Tools[0].Function.Name)
	assert.Equal(t, []string{"lib-a", "lib-b"}, got.Tools[1].LibraryIDs)
	require.NotNil(t, got.Tools[2].ConnectorID)
	assert.Equal(t, "conn-1", *got.Tools[2].ConnectorID)
	require.NotNil(t, got.Tools[2].ToolConfiguration)
	assert.Equal(t, []string{"create_issue"}, got.Tools[2].ToolConfiguration.RequiresConfirmation)
	assert.Equal(t, []string{"create_issue", "search"}, got.Tools[2].ToolConfiguration.Include)
	assert.Equal(t, []string{"delete_repo"}, got.Tools[2].ToolConfiguration.Exclude)
	assert.Nil(t, got.Tools[4].ToolConfiguration)

	assert.Equal(t, []string{"lib-a", "lib-b"}, got.LibraryIDs(), "a library two tools search is listed once")
	assert.Equal(t, []string{"conn-1"}, got.ConnectorIDs())
	require.NotNil(t, got.GuardrailsBlockOnError())
	assert.True(t, *got.GuardrailsBlockOnError())

	require.NotNil(t, got.CreatedAt)
	assert.Equal(t, time.Date(2026, 3, 4, 5, 6, 7, 0, time.UTC), got.CreatedAt.UTC())
	require.NotNil(t, got.UpdatedAt)
	assert.Equal(t, time.Date(2026, 4, 5, 6, 7, 8, 0, time.UTC), got.UpdatedAt.UTC())

	// Re-encoding shows everything the provider retained. Decoding a
	// connector tool's authorization block fails this.
	encoded, err := json.Marshal(got)
	require.NoError(t, err)
	assert.NotContains(t, string(encoded), "api-key-must-not-be-decoded")
}

// Synthetic: minimal agent with every optional field absent; no live account was checked.
func TestListAgents_MissingOptionalFieldsAreNull(t *testing.T) {
	c := staticJSONClient(t, `{"data":[{"id":"ag","name":"n","model":"m","version":0}]}`)

	agents, err := c.ListAgents(context.Background())
	require.NoError(t, err)
	require.Len(t, agents, 1)

	assert.Nil(t, agents[0].Description)
	assert.Nil(t, agents[0].Instructions)
	assert.Nil(t, agents[0].CreatedAt, "an absent timestamp stays null, not year 1")
	assert.Nil(t, agents[0].GuardrailsBlockOnError(), "no guardrails is null, not false")
	assert.Empty(t, agents[0].LibraryIDs())
	assert.Empty(t, agents[0].ConnectorIDs())
}

// Synthetic: payload shaped after the Webhook schema in the public OpenAPI spec; no live account was checked.
const webhookJSON = `{
  "id": "5f0c6d1e-0000-4000-8000-000000000001",
  "creator_id": "5f0c6d1e-0000-4000-8000-0000000000aa",
  "organization_id": "5f0c6d1e-0000-4000-8000-0000000000bb",
  "workspace_id": "5f0c6d1e-0000-4000-8000-0000000000cc",
  "owner_type": "workspace",
  "provider": "github",
  "name": "repo-events",
  "url": "https://hooks.example.invalid/in/abc",
  "http_method": "POST",
  "url_verified": true,
  "url_verification_token": "verification-token-must-not-be-decoded",
  "signature_hash_algorithm": "sha256",
  "signature_header_name": "X-Hub-Signature-256",
  "validity_period_second": 300,
  "signature_extractor_regex": null,
  "timestamp_extractor_regex": null,
  "signature_payload_pattern": null,
  "signature_encoding": "hex",
  "success_status_code": 200,
  "expires_at": "2027-01-02T03:04:05Z",
  "created_at": "2026-03-04T05:06:07Z",
  "updated_at": "2026-04-05T06:07:08Z"
}`

func TestListWebhooks_DecodesEveryModeledField(t *testing.T) {
	var gotPath string
	c := newTestClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotPath = r.URL.Path
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte("[" + webhookJSON + "]"))
	}))

	webhooks, err := c.ListWebhooks(context.Background())
	require.NoError(t, err)
	assert.Equal(t, "/v1/webhooks", gotPath)
	require.Len(t, webhooks, 1)
	got := webhooks[0]

	assert.Equal(t, "5f0c6d1e-0000-4000-8000-000000000001", got.ID)
	assert.Equal(t, "repo-events", got.Name)
	assert.Equal(t, "github", got.Provider)
	assert.Equal(t, "https://hooks.example.invalid/in/abc", got.URL)
	require.NotNil(t, got.URLVerified)
	assert.True(t, *got.URLVerified)
	require.NotNil(t, got.SignatureHashAlgorithm)
	assert.Equal(t, "sha256", *got.SignatureHashAlgorithm)
	require.NotNil(t, got.ValidityPeriodSecond)
	assert.Equal(t, int64(300), *got.ValidityPeriodSecond)
	assert.Equal(t, "workspace", got.OwnerType)
	require.NotNil(t, got.ExpiresAt)
	assert.Equal(t, time.Date(2027, 1, 2, 3, 4, 5, 0, time.UTC), got.ExpiresAt.UTC())
	require.NotNil(t, got.CreatedAt)
	require.NotNil(t, got.UpdatedAt)

	encoded, err := json.Marshal(got)
	require.NoError(t, err)
	assert.NotContains(t, string(encoded), "verification-token-must-not-be-decoded")
}

// Synthetic: unsigned, unverified, non-expiring webhook; no live account was checked.
func TestListWebhooks_MissingOptionalFieldsAreNull(t *testing.T) {
	c := staticJSONClient(t, `[{"id":"w","name":"n","provider":"custom","url":"u","owner_type":"user",`+
		`"url_verified":null,"signature_hash_algorithm":null,"validity_period_second":null,"expires_at":null}]`)

	webhooks, err := c.ListWebhooks(context.Background())
	require.NoError(t, err)
	require.Len(t, webhooks, 1)
	assert.Nil(t, webhooks[0].URLVerified, "an unverified-by-design URL is null, not false")
	assert.Nil(t, webhooks[0].SignatureHashAlgorithm)
	assert.Nil(t, webhooks[0].ValidityPeriodSecond, "no validity period is null, not 0")
	assert.Nil(t, webhooks[0].ExpiresAt)
}

// Synthetic: 401 on the webhook listing; no live account was checked.
func TestListWebhooks_AccessDeniedIsClassified(t *testing.T) {
	c := newTestClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = w.Write([]byte(`{"message":"no"}`))
	}))

	_, err := c.ListWebhooks(context.Background())
	require.Error(t, err)
	assert.True(t, IsAccessDenied(err))
}

// Synthetic: payload shaped after the Trigger schema in the public OpenAPI spec; no live account was checked.
func TestListTriggers_DecodesEveryModeledField(t *testing.T) {
	var gotPath string
	c := newTestClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotPath = r.URL.Path
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`[
		  {"id":"t1","creator_id":"u","workspace_id":"w","organization_id":"o","customer_id":"c",
		   "owner_type":"user","event_source":` + webhookJSON + `,"handler":"agents",
		   "action":{"primitive_id":"ag_0001","type":"start_agent_session"},
		   "filters":"event.type == 'push'","title":"On push","description":"Reviews pushes",
		   "metadata":{"note":"do-not-decode"},
		   "state":"deactivated_after_repeated_failures","deactivated_at":"2026-03-04T05:06:07Z"},
		  {"id":"t2","owner_type":"workspace","event_source":` + webhookJSON + `,"handler":"workflows",
		   "action":{"primitive_id":"wf-9","type":"start_workflow"},"filters":null,"title":"Nightly"}
		]`))
	}))

	triggers, err := c.ListTriggers(context.Background())
	require.NoError(t, err)
	assert.Equal(t, "/v1/triggers", gotPath)
	require.Len(t, triggers, 2)

	got := triggers[0]
	assert.Equal(t, "t1", got.ID)
	assert.Equal(t, "On push", got.Title)
	assert.Equal(t, "user", got.OwnerType)
	assert.Equal(t, "agents", got.Handler)
	assert.Equal(t, "ag_0001", got.Action.PrimitiveID)
	assert.Equal(t, TriggerActionStartAgentSession, got.Action.Type)
	require.NotNil(t, got.Filters)
	assert.Equal(t, "event.type == 'push'", *got.Filters)
	require.NotNil(t, got.EventSource)
	assert.Equal(t, "5f0c6d1e-0000-4000-8000-000000000001", got.EventSource.ID)
	assert.Equal(t, "github", got.EventSource.Provider)

	assert.Equal(t, new("u"), got.CreatorID)
	assert.Equal(t, new("Reviews pushes"), got.Description)
	assert.Equal(t, new("deactivated_after_repeated_failures"), got.State)
	require.NotNil(t, got.DeactivatedAt)
	assert.Equal(t, time.Date(2026, 3, 4, 5, 6, 7, 0, time.UTC), got.DeactivatedAt.UTC())
	assert.Nil(t, triggers[1].CreatorID)
	assert.Nil(t, triggers[1].State, "an unreported state must not read as active")
	assert.Nil(t, triggers[1].DeactivatedAt)

	assert.Nil(t, triggers[1].Filters, "no filter is null, not an empty expression")
	assert.Equal(t, "start_workflow", triggers[1].Action.Type)
}

// Synthetic: connector payload carrying the ownership, credential-state and blocking fields; no live account was checked.
func TestListConnectors_DecodesOwnershipAndBlocking(t *testing.T) {
	c := staticJSONClient(t, `{"items":[{"id":"c1","name":"jira","title":"Jira","description":"",
		"owner_type":"workspace","owner_id":"ws-1","creator_id":"user-1","visibility":"shared_workspace",
		"private_tool_execution":false,"protocol":"http","is_authenticated":false,"blocked_by":["org","user"],
		"connection_preferences":[
		  {"consumer_type":"org","http_proxy_enabled":true,"tool_configuration":{}},
		  {"consumer_type":"workspace","http_proxy_enabled":false,"tool_configuration":{}}
		]}],"pagination":{"page_size":100}}`)

	connectors, err := c.ListConnectors(context.Background())
	require.NoError(t, err)
	require.Len(t, connectors, 1)
	got := connectors[0]

	require.NotNil(t, got.Title)
	assert.Equal(t, "Jira", *got.Title)
	require.NotNil(t, got.OwnerID)
	assert.Equal(t, "ws-1", *got.OwnerID)
	require.NotNil(t, got.CreatorID)
	assert.Equal(t, "user-1", *got.CreatorID)
	assert.Equal(t, []string{"org", "user"}, got.BlockedBy)
	require.Len(t, got.ConnectionPreferences, 2)
	require.NotNil(t, got.HTTPProxyEnabled())
	assert.False(t, *got.HTTPProxyEnabled(), "a workspace-level false switches raw HTTP off")
}

// Synthetic: file record carrying visibility and expiry; no live account was checked.
func TestListFiles_DecodesVisibilityAndExpiry(t *testing.T) {
	c := staticJSONClient(t, `{"object":"list","total":2,"data":[
		{"id":"f1","object":"file","bytes":1,"created_at":1,"filename":"a.jsonl","purpose":"batch",
		 "sample_type":"batch_request","source":"upload","visibility":"user","expires_at":1767225600},
		{"id":"f2","object":"file","bytes":1,"created_at":1,"filename":"b.jsonl","purpose":"batch",
		 "sample_type":"batch_request","source":"upload"}]}`)

	files, err := c.ListFiles(context.Background())
	require.NoError(t, err)
	require.Len(t, files, 2)
	require.NotNil(t, files[0].Visibility)
	assert.Equal(t, "user", *files[0].Visibility)
	require.NotNil(t, files[0].ExpiresAt)
	assert.Equal(t, int64(1767225600), *files[0].ExpiresAt)
	assert.Nil(t, files[1].Visibility)
	assert.Nil(t, files[1].ExpiresAt, "a file that does not expire has no expiry")
}

// Synthetic: batch run through an agent rather than a model; no live account was checked.
func TestListBatchJobs_DecodesAgentID(t *testing.T) {
	c := staticJSONClient(t, `{"object":"list","total":1,"data":[{"id":"b1","input_files":["f1"],
		"endpoint":"/v1/agents/completions","model":null,"agent_id":"ag_0001","errors":[],"status":"SUCCESS",
		"created_at":1,"total_requests":1,"completed_requests":1,"succeeded_requests":1,"failed_requests":0}]}`)

	jobs, err := c.ListBatchJobs(context.Background())
	require.NoError(t, err)
	require.Len(t, jobs, 1)
	require.NotNil(t, jobs[0].AgentID)
	assert.Equal(t, "ag_0001", *jobs[0].AgentID)
	assert.Nil(t, jobs[0].Model)
}

// Synthetic: tool fields from the public client-python ConnectorTool model; no live account was checked.
const connectorWithToolsJSON = `{
  "id": "conn-1", "name": "github", "description": "", "protocol": "mcp", "visibility": "private", "owner_type": "user",
  "tools": [
    {"id": "tool-1", "name": "create_issue", "description": "Create an issue", "visibility": "shared_org",
     "active": true, "system_prompt": "Only file bugs", "execution_config": {"type": "remote", "timeout": 30},
     "jsonschema": {"type": "object"},
     "created_at": "2026-01-02T03:04:05Z", "modified_at": "2026-02-03T04:05:06Z"},
    {"id": "tool-2", "name": "search", "description": "Search", "visibility": "private",
     "execution_config": null, "created_at": "2026-01-02T03:04:05Z", "modified_at": "2026-01-02T03:04:05Z"}
  ]
}`

func TestGetConnector_DecodesTools(t *testing.T) {
	var path string
	c := newTestClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		path = r.URL.Path
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(connectorWithToolsJSON))
	}))

	got, err := c.GetConnector(context.Background(), "conn-1")
	require.NoError(t, err)
	assert.Equal(t, "/v1/connectors/conn-1", path)
	require.NotNil(t, got.Tools)
	tools := *got.Tools
	require.Len(t, tools, 2)

	tool := tools[0]
	assert.Equal(t, "tool-1", tool.ID)
	assert.Equal(t, "create_issue", tool.Name)
	assert.Equal(t, "Create an issue", tool.Description)
	assert.Equal(t, "shared_org", tool.Visibility)
	require.NotNil(t, tool.Active)
	assert.True(t, *tool.Active)
	require.NotNil(t, tool.SystemPrompt)
	assert.Equal(t, "Only file bugs", *tool.SystemPrompt)
	require.NotNil(t, tool.ExecutionType())
	assert.Equal(t, "remote", *tool.ExecutionType())
	require.NotNil(t, tool.CreatedAt)
	assert.Equal(t, time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC), tool.CreatedAt.UTC())
	require.NotNil(t, tool.ModifiedAt)
	assert.Equal(t, time.Date(2026, 2, 3, 4, 5, 6, 0, time.UTC), tool.ModifiedAt.UTC())

	assert.Nil(t, tools[1].Active, "an unstated active flag must stay null")
	assert.Nil(t, tools[1].SystemPrompt)
	assert.Nil(t, tools[1].ExecutionType())
}

// Synthetic: a listing that omits the tool list and one that carries an empty list.
func TestListConnectors_ToolsAbsentIsDistinctFromEmpty(t *testing.T) {
	c := staticJSONClient(t, `{"items": [
	  {"id": "a", "name": "a", "description": "", "protocol": "mcp", "visibility": "private", "owner_type": "user"},
	  {"id": "b", "name": "b", "description": "", "protocol": "mcp", "visibility": "private", "owner_type": "user", "tools": []}
	], "pagination": {"page_size": 100, "next_cursor": null}}`)

	got, err := c.ListConnectors(context.Background())
	require.NoError(t, err)
	require.Len(t, got, 2)
	assert.Nil(t, got[0].Tools, "an absent tool list must not read as no tools")
	require.NotNil(t, got[1].Tools)
	assert.Empty(t, *got[1].Tools)
}

// Synthetic: field names from the client-python CredentialsResponse, AuthenticationConfiguration and CredentialsStatus models.
func TestListConnectorCredentials(t *testing.T) {
	var path string
	c := newTestClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		path = r.URL.Path
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"credentials": [
		  {"name": "default", "title": "Org token", "authentication_type": "bearer", "scope": "org",
		   "is_default": true, "creator_id": "user-1",
		   "status": {"status_type": "invalid", "last_checked_at": "2026-02-03T04:05:06Z",
		              "error_http_code": 401, "error_message": "oauth expired"}},
		  {"name": "fresh", "authentication_type": "oauth2", "scope": "org", "status": null}
		], "connector_preset_credentials_for_auth": ["bearer"]}`))
	}))

	got, err := c.ListConnectorCredentials(context.Background(), "conn-1", CredentialScopeOrganization)
	require.NoError(t, err)
	assert.Equal(t, "/v1/connectors/conn-1/organization/credentials", path)
	require.Len(t, got, 2)

	cred := got[0]
	assert.Equal(t, "default", cred.Name)
	require.NotNil(t, cred.Title)
	assert.Equal(t, "Org token", *cred.Title)
	assert.Equal(t, "bearer", cred.AuthenticationType)
	assert.Equal(t, "org", cred.Scope)
	assert.True(t, cred.IsDefault)
	require.NotNil(t, cred.CreatorID)
	assert.Equal(t, "user-1", *cred.CreatorID)
	require.NotNil(t, cred.Status)
	assert.Equal(t, "invalid", cred.Status.StatusType)
	require.NotNil(t, cred.Status.LastCheckedAt)
	assert.Equal(t, time.Date(2026, 2, 3, 4, 5, 6, 0, time.UTC), cred.Status.LastCheckedAt.UTC())
	require.NotNil(t, cred.Status.ErrorMessage)
	assert.Equal(t, "oauth expired", *cred.Status.ErrorMessage)

	assert.False(t, got[1].IsDefault)
	assert.Nil(t, got[1].Status, "a credential never checked has no status")
	assert.Nil(t, got[1].Title)
}

// Synthetic: field names from the client-python AgentAliasResponse model.
func TestListAgentAliases(t *testing.T) {
	var path string
	c := newTestClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		path = r.URL.Path
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`[{"alias": "prod", "version": 4, "created_at": "2026-01-02T03:04:05Z", "updated_at": "2026-02-03T04:05:06Z"}]`))
	}))

	got, err := c.ListAgentAliases(context.Background(), "ag-1")
	require.NoError(t, err)
	assert.Equal(t, "/v1/agents/ag-1/aliases", path)
	require.Len(t, got, 1)
	assert.Equal(t, "prod", got[0].Alias)
	assert.Equal(t, int64(4), got[0].Version)
	require.NotNil(t, got[0].CreatedAt)
	assert.Equal(t, time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC), got[0].CreatedAt.UTC())
	require.NotNil(t, got[0].UpdatedAt)
	assert.Equal(t, time.Date(2026, 2, 3, 4, 5, 6, 0, time.UTC), got[0].UpdatedAt.UTC())
}

// Synthetic: field names from the client-python Agent and CompletionArgs models.
func TestListAgents_DecodesConfigurationFields(t *testing.T) {
	c := staticJSONClient(t, `{"data": [
	  {"id": "ag-1", "name": "a", "model": "mistral-large-latest", "version": 3, "versions": [1, 2, 3],
	   "deployment_chat": true, "source": "api", "owner_id": "user-1", "version_message": "tighten tools",
	   "metadata": {"team": "sec", "tier": 2},
	   "completion_args": {"temperature": 0.2, "max_tokens": 512, "tool_choice": "required", "reasoning_effort": "high", "top_p": 0.9},
	   "created_at": "2026-01-02T03:04:05Z", "updated_at": "2026-01-02T03:04:05Z"},
	  {"id": "ag-2", "name": "b", "model": "m", "version": 1, "versions": [1], "deployment_chat": false, "source": "console",
	   "completion_args": {"temperature": 0, "tool_choice": "auto"},
	   "created_at": "2026-01-02T03:04:05Z", "updated_at": "2026-01-02T03:04:05Z"},
	  {"id": "ag-3", "name": "c", "model": "m", "version": 1, "versions": [1], "deployment_chat": false, "source": "api",
	   "created_at": "2026-01-02T03:04:05Z", "updated_at": "2026-01-02T03:04:05Z"}
	], "next_page_token": null}`)

	got, err := c.ListAgents(context.Background())
	require.NoError(t, err)
	require.Len(t, got, 3)

	a := got[0]
	args := a.Args()
	require.NotNil(t, args.Temperature)
	assert.Equal(t, 0.2, *args.Temperature)
	require.NotNil(t, args.MaxTokens)
	assert.Equal(t, int64(512), *args.MaxTokens)
	require.NotNil(t, args.ToolChoice)
	assert.Equal(t, "required", *args.ToolChoice)
	require.NotNil(t, args.ReasoningEffort)
	assert.Equal(t, "high", *args.ReasoningEffort)
	assert.True(t, a.DeploymentChat)
	assert.Equal(t, "api", a.Source)
	require.NotNil(t, a.OwnerID)
	assert.Equal(t, "user-1", *a.OwnerID)
	require.NotNil(t, a.VersionMessage)
	assert.Equal(t, "tighten tools", *a.VersionMessage)
	assert.Equal(t, []int64{1, 2, 3}, a.Versions)
	assert.Equal(t, map[string]any{"team": "sec", "tier": float64(2)}, a.Metadata)

	b := got[1].Args()
	require.NotNil(t, b.Temperature, "an explicit temperature of 0 must not read as unset")
	assert.Equal(t, 0.0, *b.Temperature)
	assert.Nil(t, b.MaxTokens)
	assert.Nil(t, b.ReasoningEffort)
	assert.False(t, got[1].DeploymentChat)

	none := got[2].Args()
	assert.Nil(t, none.Temperature)
	assert.Nil(t, none.ToolChoice)
	assert.Nil(t, got[2].OwnerID)
	assert.Nil(t, got[2].Metadata)
}

// cursorQueryServer records each request's query and serves the pages given,
// one per request, as raw JSON.
type cursorQueryServer struct {
	pages   []string
	queries []map[string]string
	paths   []string
}

func (s *cursorQueryServer) handler(t *testing.T) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		q := map[string]string{}
		for k := range r.URL.Query() {
			q[k] = r.URL.Query().Get(k)
		}
		s.queries = append(s.queries, q)
		s.paths = append(s.paths, r.URL.Path)
		i := len(s.queries) - 1
		require.Less(t, i, len(s.pages), "walk requested more pages than served")
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(s.pages[i]))
	}
}

// Synthetic: field names and camel-case paging from the public client-python Skill and SkillsListRequest models; no live account was checked.
func TestListSkills_CamelCasePagingAndFields(t *testing.T) {
	srv := &cursorQueryServer{pages: []string{
		`{"data": [{"id": "sk-1", "name": "review", "definition": {"description": "Use for code review"},
		   "latestVersion": 3, "sharingScope": "workspace",
		   "createdAt": "2026-01-02T03:04:05Z", "updatedAt": "2026-02-03T04:05:06Z"}],
		  "nextPageToken": "t1"}`,
		`{"data": [{"id": "sk-2", "name": "bare"}], "nextPageToken": ""}`,
	}}
	c := newTestClient(t, srv.handler(t))

	got, err := c.ListSkills(context.Background())
	require.NoError(t, err)
	require.Len(t, got, 2)
	assert.Equal(t, []string{"/v2/skills", "/v2/skills"}, srv.paths)
	assert.Equal(t, map[string]string{"pageSize": "50"}, srv.queries[0])
	assert.Equal(t, map[string]string{"pageSize": "50", "pageToken": "t1"}, srv.queries[1])

	s := got[0]
	assert.Equal(t, "sk-1", s.ID)
	assert.Equal(t, "review", s.Name)
	require.NotNil(t, s.DefinitionDescription())
	assert.Equal(t, "Use for code review", *s.DefinitionDescription())
	require.NotNil(t, s.LatestVersion)
	assert.Equal(t, int64(3), *s.LatestVersion)
	require.NotNil(t, s.SharingScope)
	assert.Equal(t, "workspace", *s.SharingScope)
	require.NotNil(t, s.CreatedAt)
	assert.Equal(t, time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC), s.CreatedAt.UTC())
	require.NotNil(t, s.UpdatedAt)
	assert.Equal(t, time.Date(2026, 2, 3, 4, 5, 6, 0, time.UTC), s.UpdatedAt.UTC())

	bare := got[1]
	assert.Nil(t, bare.DefinitionDescription())
	assert.Nil(t, bare.LatestVersion)
	assert.Nil(t, bare.SharingScope)
	assert.Nil(t, bare.CreatedAt)
}

// Synthetic: field names from the client-python SkillVersion model.
func TestListSkillVersions(t *testing.T) {
	srv := &cursorQueryServer{pages: []string{
		`{"data": [{"version": 1, "notes": "first", "aliases": ["stable"], "createdAt": "2026-01-02T03:04:05Z"},
		           {"version": 2}]}`,
	}}
	c := newTestClient(t, srv.handler(t))

	got, err := c.ListSkillVersions(context.Background(), "sk/1")
	require.NoError(t, err)
	require.Len(t, got, 2)
	assert.Equal(t, "/v2/skills/sk/1/versions", srv.paths[0])
	assert.Equal(t, int64(1), got[0].Version)
	require.NotNil(t, got[0].Notes)
	assert.Equal(t, "first", *got[0].Notes)
	assert.Equal(t, []string{"stable"}, got[0].Aliases)
	require.NotNil(t, got[0].CreatedAt)
	assert.Nil(t, got[1].Notes)
	assert.Nil(t, got[1].CreatedAt)
}

// Synthetic: field names from the client-python WorkflowBasicDefinition and WorkflowListResponse models.
func TestListWorkflows_FollowsNextCursor(t *testing.T) {
	srv := &cursorQueryServer{pages: []string{
		`{"workflows": [{"id": "wf-1", "name": "nightly", "display_name": "Nightly", "archived": false,
		   "description": "runs nightly", "tags": ["ops"], "metadata": {"shared_namespace": null}}],
		  "next_cursor": "c1"}`,
		`{"workflows": [{"id": "wf-2", "name": "shared", "display_name": "Shared", "archived": true,
		   "metadata": {"shared_namespace": "shared:tools"}}], "next_cursor": null}`,
	}}
	c := newTestClient(t, srv.handler(t))

	got, err := c.ListWorkflows(context.Background())
	require.NoError(t, err)
	require.Len(t, got, 2)
	assert.Equal(t, map[string]string{"limit": "50"}, srv.queries[0])
	assert.Equal(t, map[string]string{"limit": "50", "cursor": "c1"}, srv.queries[1])

	w := got[0]
	assert.Equal(t, "wf-1", w.ID)
	assert.Equal(t, "nightly", w.Name)
	assert.Equal(t, "Nightly", w.DisplayName)
	require.NotNil(t, w.Description)
	assert.Equal(t, "runs nightly", *w.Description)
	assert.False(t, w.Archived)
	assert.Equal(t, []string{"ops"}, w.Tags)
	assert.Nil(t, w.SharedNamespace())

	assert.True(t, got[1].Archived)
	require.NotNil(t, got[1].SharedNamespace())
	assert.Equal(t, "shared:tools", *got[1].SharedNamespace())
	assert.Nil(t, got[1].Description)
}

// Synthetic: a server that hands back the same cursor forever.
func TestListWorkflows_RepeatedCursorTerminates(t *testing.T) {
	page := `{"workflows": [{"id": "wf-1", "name": "a", "display_name": "A", "archived": false}], "next_cursor": "same"}`
	srv := &cursorQueryServer{pages: []string{page, page, page}}
	c := newTestClient(t, srv.handler(t))

	got, err := c.ListWorkflows(context.Background())
	require.NoError(t, err)
	assert.Len(t, srv.queries, 2)
	assert.Len(t, got, 2)
}

// Synthetic: field names from the client-python DeploymentResponse and DeploymentListResponse models.
func TestListWorkflowDeployments_IncludesInactiveAndDecodes(t *testing.T) {
	srv := &cursorQueryServer{pages: []string{
		`{"deployments": [{"id": "dep-1", "name": "prod", "is_active": true, "is_hardened": true, "owner": "user-1",
		   "worker_count": 3, "active_worker_count": 2, "locations": ["k8s", "managed"],
		   "created_at": "2026-01-02T03:04:05Z", "last_heartbeat": "2026-02-03T04:05:06Z",
		   "managed": {"service_id": "svc-1", "created_by": "user-1", "updated_by": "user-2", "deployed_by": "user-3",
		     "deployed_at": "2026-02-01T00:00:00Z", "runtime_credential_id": "cred-1",
		     "spec": {"registry_secret": "secret:workspace:do-not-decode"}},
		   "updated_at": "2026-02-03T04:05:06Z"},
		  {"id": "dep-2", "name": "admin", "is_active": false, "created_at": "2026-01-02T03:04:05Z",
		   "last_heartbeat": "2026-01-02T03:04:05Z", "updated_at": "2026-01-02T03:04:05Z", "owner": null}],
		  "next_cursor": null, "workspace_id": "ws-1"}`,
	}}
	c := newTestClient(t, srv.handler(t))

	got, err := c.ListWorkflowDeployments(context.Background())
	require.NoError(t, err)
	assert.Equal(t, "/v1/workflows/deployments", srv.paths[0])
	assert.Equal(t, map[string]string{"active_only": "false", "limit": "100"}, srv.queries[0])
	require.Len(t, got, 2)

	d := got[0]
	assert.Equal(t, "dep-1", d.ID)
	assert.Equal(t, "prod", d.Name)
	assert.True(t, d.IsActive)
	assert.True(t, d.IsHardened)
	require.NotNil(t, d.Owner)
	assert.Equal(t, "user-1", *d.Owner)
	assert.Equal(t, int64(3), d.WorkerCount)
	assert.Equal(t, int64(2), d.ActiveWorkerCount)
	assert.Equal(t, []string{"k8s", "managed"}, d.Locations)
	require.NotNil(t, d.CreatedAt)
	assert.Equal(t, time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC), d.CreatedAt.UTC())
	require.NotNil(t, d.LastHeartbeat)
	assert.Equal(t, time.Date(2026, 2, 3, 4, 5, 6, 0, time.UTC), d.LastHeartbeat.UTC())

	managed := d.ManagedService()
	assert.Equal(t, new("user-1"), managed.CreatedBy)
	assert.Equal(t, new("user-2"), managed.UpdatedBy)
	assert.Equal(t, new("user-3"), managed.DeployedBy)
	assert.Equal(t, new("cred-1"), managed.RuntimeCredentialID)
	require.NotNil(t, managed.DeployedAt)
	assert.Equal(t, time.Date(2026, 2, 1, 0, 0, 0, 0, time.UTC), managed.DeployedAt.UTC())
	assert.Equal(t, ManagedDeployment{}, got[1].ManagedService(), "a self-hosted deployment has no managed service")

	assert.False(t, got[1].IsHardened, "an absent is_hardened reads as the API default false")
	assert.Nil(t, got[1].Owner, "an administrator-managed deployment has no owner")
}

// Synthetic: field names from the client-python ScheduleDefinitionOutput and WorkflowScheduleListResponse models.
func TestListWorkflowSchedules_FollowsTokenAndDecodes(t *testing.T) {
	srv := &cursorQueryServer{pages: []string{
		`{"schedules": [{"schedule_id": "sch-1", "workflow_name": "nightly", "deployment_name": "prod",
		   "paused": true, "cron_expressions": ["0 2 * * *"], "time_zone_name": "Europe/Paris",
		   "start_at": "2026-01-02T03:04:05Z", "end_at": "2027-01-02T03:04:05Z",
		   "remaining_executions": 0, "user_id": "user-1", "input": {"secret": "do-not-decode"},
		   "note": "paused for the freeze", "intervals": [{"every": "PT15M", "offset": null}],
		   "calendars": [{"hour": [{"start": 9, "end": 17, "step": 2}], "comment": "office hours"}],
		   "skip": [{"day_of_month": [{"start": 25}], "month": [{"start": 12}]}],
		   "future_executions": [{"scheduled_at": "2026-02-01T02:00:00Z"}],
		   "recent_executions": [{"scheduled_at": "2026-01-31T02:00:00Z", "started_at": "2026-01-31T02:00:03Z", "execution_id": "ex-1"}]}],
		  "next_page_token": "p2"}`,
		`{"schedules": [{"schedule_id": "sch-2", "workflow_name": "adhoc", "paused": false,
		   "deployment_name": null, "remaining_executions": null}]}`,
	}}
	c := newTestClient(t, srv.handler(t))

	got, err := c.ListWorkflowSchedules(context.Background())
	require.NoError(t, err)
	require.Len(t, got, 2)
	assert.Equal(t, map[string]string{"page_size": "50"}, srv.queries[0])
	assert.Equal(t, map[string]string{"page_size": "50", "next_page_token": "p2"}, srv.queries[1])

	s := got[0]
	assert.Equal(t, "sch-1", s.ScheduleID)
	assert.Equal(t, "nightly", s.WorkflowName)
	require.NotNil(t, s.DeploymentName)
	assert.Equal(t, "prod", *s.DeploymentName)
	assert.True(t, s.Paused)
	assert.Equal(t, []string{"0 2 * * *"}, s.CronExpressions)
	require.NotNil(t, s.TimeZoneName)
	assert.Equal(t, "Europe/Paris", *s.TimeZoneName)
	require.NotNil(t, s.StartAt)
	assert.Equal(t, time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC), s.StartAt.UTC())
	require.NotNil(t, s.EndAt)
	assert.Equal(t, time.Date(2027, 1, 2, 3, 4, 5, 0, time.UTC), s.EndAt.UTC())
	require.NotNil(t, s.RemainingExecutions, "an exhausted schedule reports 0, not null")
	assert.Equal(t, int64(0), *s.RemainingExecutions)
	require.NotNil(t, s.UserID)
	assert.Equal(t, "user-1", *s.UserID)

	assert.Equal(t, new("paused for the freeze"), s.Note)
	secs, ok := s.IntervalSeconds()
	assert.True(t, ok)
	assert.Equal(t, []int64{900}, secs)
	require.Len(t, s.Calendars, 1)
	assert.Equal(t, []ScheduleRange{{Start: 9, End: 17, Step: 2}}, s.Calendars[0].Hour)
	assert.Equal(t, new("office hours"), s.Calendars[0].Comment)
	require.Len(t, s.Skip, 1)
	assert.Equal(t, []ScheduleRange{{Start: 25}}, s.Skip[0].DayOfMonth)
	require.Len(t, s.FutureExecutions, 1)
	assert.Equal(t, time.Date(2026, 2, 1, 2, 0, 0, 0, time.UTC), s.FutureExecutions[0].ScheduledAt.UTC())
	require.Len(t, s.RecentExecutions, 1)
	assert.Equal(t, "ex-1", s.RecentExecutions[0].ExecutionID)
	assert.Equal(t, time.Date(2026, 1, 31, 2, 0, 3, 0, time.UTC), s.RecentExecutions[0].StartedAt.UTC())
	encoded, err := json.Marshal(got)
	require.NoError(t, err)
	assert.NotContains(t, string(encoded), "do-not-decode")

	assert.Nil(t, got[1].DeploymentName)
	assert.Nil(t, got[1].RemainingExecutions, "null means unlimited")
	assert.Nil(t, got[1].StartAt)
}

// offsetServer serves service accounts carrying only an id, paged by offset
// and limit under "items". A stuck server ignores the offset.
type offsetServer struct {
	total     int
	stuck     bool
	failAfter int
	requests  int
	offsets   []string
	limits    []string
}

func (s *offsetServer) handler(t *testing.T) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		s.requests++
		s.offsets = append(s.offsets, r.URL.Query().Get("offset"))
		s.limits = append(s.limits, r.URL.Query().Get("limit"))
		if s.failAfter > 0 && s.requests > s.failAfter {
			w.WriteHeader(http.StatusInternalServerError)
			_, _ = w.Write([]byte(`{"message":"walk did not terminate"}`))
			return
		}

		start, err := strconv.Atoi(r.URL.Query().Get("offset"))
		require.NoError(t, err)
		limit, err := strconv.Atoi(r.URL.Query().Get("limit"))
		require.NoError(t, err)
		if s.stuck {
			start = 0
		}
		items := []map[string]any{}
		for i := start; i < start+limit && i < s.total; i++ {
			items = append(items, map[string]any{"id": fmt.Sprintf("sa-%d", i)})
		}
		w.Header().Set("Content-Type", "application/json")
		require.NoError(t, json.NewEncoder(w).Encode(map[string]any{"items": items}))
	}
}

// Synthetic: 250 accounts over three pages; no live account was checked.
func TestListServiceAccounts_FollowsOffsetToTheEnd(t *testing.T) {
	srv := &offsetServer{total: 250}
	c := newTestClient(t, srv.handler(t))

	got, err := c.ListServiceAccounts(context.Background())
	require.NoError(t, err)
	require.Len(t, got, 250)
	assert.Equal(t, "sa-0", got[0].ID)
	assert.Equal(t, "sa-249", got[249].ID)
	assert.Equal(t, []string{"0", "100", "200"}, srv.offsets)
	assert.Equal(t, []string{"100", "100", "100"}, srv.limits)
}

// Synthetic: exactly one full page, so the walk needs an empty page to stop.
func TestListServiceAccounts_FullLastPageEndsOnEmptyPage(t *testing.T) {
	srv := &offsetServer{total: 100}
	c := newTestClient(t, srv.handler(t))

	got, err := c.ListServiceAccounts(context.Background())
	require.NoError(t, err)
	assert.Len(t, got, 100)
	assert.Equal(t, 2, srv.requests)
}

// Synthetic: a server that ignores the offset and serves page one forever.
func TestListServiceAccounts_IgnoredOffsetTerminates(t *testing.T) {
	srv := &offsetServer{total: 300, stuck: true, failAfter: 5}
	c := newTestClient(t, srv.handler(t))

	got, err := c.ListServiceAccounts(context.Background())
	require.NoError(t, err)
	assert.Len(t, got, 100, "the repeated page must not be appended")
	assert.Equal(t, 2, srv.requests)
}

// Synthetic: field names from the public client-python ServiceAccount model; no live account was checked.
func TestListServiceAccounts_DecodesEveryModeledField(t *testing.T) {
	c := staticJSONClient(t, `{"items": [
	  {"id": "sa-1", "name": "ci-deployer", "customer_id": "cus-1", "organization_id": "org-1",
	   "workspace_id": "ws-1", "description": "deploys from CI",
	   "kind": "agent", "owner_id": "sa-2", "owner_type": "service_account", "suspended_at": "2026-04-05T06:07:08Z",
	   "created_at": "2026-01-02T03:04:05Z", "updated_at": "2026-02-03T04:05:06Z", "deleted_at": null},
	  {"id": "sa-2", "name": "no-desc", "customer_id": "cus-1", "organization_id": "org-1",
	   "workspace_id": "ws-2", "description": null,
	   "created_at": "2026-01-02T03:04:05Z", "updated_at": "2026-01-02T03:04:05Z", "deleted_at": null}
	]}`)

	got, err := c.ListServiceAccounts(context.Background())
	require.NoError(t, err)
	require.Len(t, got, 2)
	sa := got[0]
	assert.Equal(t, "sa-1", sa.ID)
	assert.Equal(t, "ci-deployer", sa.Name)
	require.NotNil(t, sa.Description)
	assert.Equal(t, "deploys from CI", *sa.Description)
	assert.Equal(t, "org-1", sa.OrganizationID)
	assert.Equal(t, "ws-1", sa.WorkspaceID)
	require.NotNil(t, sa.CreatedAt)
	assert.Equal(t, time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC), sa.CreatedAt.UTC())
	require.NotNil(t, sa.UpdatedAt)
	assert.Equal(t, time.Date(2026, 2, 3, 4, 5, 6, 0, time.UTC), sa.UpdatedAt.UTC())

	assert.Equal(t, new("agent"), sa.Kind)
	assert.Equal(t, new("sa-2"), sa.OwnerID)
	assert.Equal(t, new(PrincipalTypeServiceAccount), sa.OwnerType)
	require.NotNil(t, sa.SuspendedAt)
	assert.Equal(t, time.Date(2026, 4, 5, 6, 7, 8, 0, time.UTC), sa.SuspendedAt.UTC())
	assert.Nil(t, got[1].SuspendedAt, "an account that is not suspended has no suspension time")
	assert.Nil(t, got[1].OwnerID)

	assert.Nil(t, got[1].Description, "a null description must stay null, not empty")
}

// Synthetic: role bindings as the client-python ServiceAccountRole model describes them.
func TestListServiceAccountRoleIDs(t *testing.T) {
	var path string
	c := newTestClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		path = r.URL.EscapedPath()
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"items": [{"role_id": "role-a"}, {"role_id": ""}, {"role_id": "role-b"}]}`))
	}))

	got, err := c.ListServiceAccountRoleIDs(context.Background(), "sa/1")
	require.NoError(t, err)
	assert.Equal(t, []string{"role-a", "role-b"}, got)
	assert.Equal(t, "/v1/service-accounts/sa%2F1/roles", path)
}

// Synthetic: field names from the client-python AssignableServiceAccountRole model.
func TestListAssignableRoles(t *testing.T) {
	var workspace string
	c := newTestClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		assert.Equal(t, "/v1/service-accounts/assignable-roles", r.URL.Path)
		workspace = r.URL.Query().Get("workspace_id")
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"items": [
		  {"uuid": "role-a", "name": "Reader", "description": "Reads things", "is_custom_role": false},
		  {"uuid": "role-b", "name": "Deployer", "description": "Org-defined", "is_custom_role": true}
		]}`))
	}))

	got, err := c.ListAssignableRoles(context.Background(), "ws 1")
	require.NoError(t, err)
	assert.Equal(t, "ws 1", workspace)
	require.Len(t, got, 2)
	assert.Equal(t, WorkspaceRole{UUID: "role-a", Name: "Reader", Description: "Reads things"}, got[0])
	assert.True(t, got[1].IsCustomRole)
}

// Synthetic: the run listing from the published API reference; no live account
// was checked. A token to older runs is not followed.
func TestListWorkflowRuns_ReadsOnePageNewestFirst(t *testing.T) {
	srv := &cursorQueryServer{pages: []string{
		`{"executions": [
		  {"workflow_name": "nightly", "execution_id": "ex-1", "run_id": "run-1", "root_execution_id": "ex-1",
		   "deployment_name": "prod", "user_id": "user-1", "status": "COMPLETED",
		   "start_time": "2026-01-02T03:04:05Z", "end_time": "2026-01-02T03:05:05Z"},
		  {"workflow_name": "nightly", "execution_id": "ex-2", "root_execution_id": "ex-2", "user_id": null,
		   "status": null, "start_time": "2026-01-01T03:04:05Z", "end_time": null}],
		  "next_page_token": "older"}`,
	}}
	c := newTestClient(t, srv.handler(t))

	runs, err := c.ListWorkflowRuns(context.Background(), "wf-1")
	require.NoError(t, err)
	assert.Equal(t, []string{"/v1/workflows/runs"}, srv.paths)
	assert.Equal(t, map[string]string{"workflow_identifier": "wf-1", "sort_by": "start_time", "order": "desc", "page_size": "100"}, srv.queries[0])
	require.Len(t, runs, 2)
	assert.Equal(t, "ex-1", runs[0].ExecutionID)
	assert.Equal(t, new("run-1"), runs[0].RunID)
	assert.Equal(t, new("prod"), runs[0].DeploymentName)
	assert.Equal(t, new("user-1"), runs[0].UserID)
	assert.Equal(t, new("COMPLETED"), runs[0].Status)
	require.NotNil(t, runs[0].EndTime)
	assert.Equal(t, time.Date(2026, 1, 2, 3, 5, 5, 0, time.UTC), runs[0].EndTime.UTC())
	assert.Nil(t, runs[1].EndTime, "a run in progress has no end")
	assert.Nil(t, runs[1].UserID)
}
