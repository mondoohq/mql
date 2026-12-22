// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/providers/huggingface/internal/huggingface-hub-go/models"
)

func TestParseNextLink(t *testing.T) {
	tests := []struct {
		name   string
		header string
		want   string
	}{
		{"empty", "", ""},
		{"no next rel", `<https://hf.co/api/models?cursor=a>; rel="prev"`, ""},
		{"single next", `<https://hf.co/api/models?cursor=a>; rel="next"`, "https://hf.co/api/models?cursor=a"},
		{"next among many", `<https://hf.co/api/models?cursor=z>; rel="prev", <https://hf.co/api/models?cursor=a>; rel="next"`, "https://hf.co/api/models?cursor=a"},
		{"unquoted rel", `<https://hf.co/next>; rel=next`, "https://hf.co/next"},
		{"malformed no brackets", `https://hf.co/next; rel="next"`, ""},
		{"malformed no rel param", `<https://hf.co/next>`, ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.Equal(t, tt.want, parseNextLink(tt.header))
		})
	}
}

func TestEscapeRepoID(t *testing.T) {
	tests := []struct {
		in   string
		want string
	}{
		{"meta-llama/Llama-3.1-8B", "meta-llama/Llama-3.1-8B"},
		{"gpt2", "gpt2"},
		{"owner/name with space", "owner/name%20with%20space"},
		{"owner/sub/name", "owner/sub%2Fname"}, // only the first "/" is a separator
	}
	for _, tt := range tests {
		t.Run(tt.in, func(t *testing.T) {
			assert.Equal(t, tt.want, escapeRepoID(tt.in))
		})
	}
}

func TestBuildURL(t *testing.T) {
	a := NewAPI("https://huggingface.co", http.DefaultClient, "")

	u, err := a.buildURL("models?author=acme&limit=1000")
	require.NoError(t, err)
	assert.Equal(t, "https://huggingface.co/api/models?author=acme&limit=1000", u)

	u, err = a.buildURL("whoami-v2")
	require.NoError(t, err)
	assert.Equal(t, "https://huggingface.co/api/whoami-v2", u)
}

// TestListModelsPagination proves the list loop follows the rel="next" Link
// header across pages instead of truncating at the first page.
func TestListModelsPagination(t *testing.T) {
	var srv *httptest.Server
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		assert.Equal(t, "/api/models", r.URL.Path)
		switch r.URL.Query().Get("cursor") {
		case "":
			// First page: two models plus a link to the next page.
			w.Header().Set("Link", fmt.Sprintf(`<%s/api/models?cursor=page2>; rel="next"`, srv.URL))
			_, _ = w.Write([]byte(`[{"id":"acme/one"},{"id":"acme/two"}]`))
		case "page2":
			// Last page: one model, no Link header.
			_, _ = w.Write([]byte(`[{"id":"acme/three"}]`))
		default:
			t.Fatalf("unexpected cursor %q", r.URL.Query().Get("cursor"))
		}
	}))
	defer srv.Close()

	a := NewAPI(srv.URL, srv.Client(), "")
	opts := models.NewModelListOptions()
	opts.Author = "acme"

	list, err := a.ListModels(context.Background(), opts)
	require.NoError(t, err)
	require.Len(t, list.Models, 3)
	assert.Equal(t, "acme/one", list.Models[0].ID)
	assert.Equal(t, "acme/three", list.Models[2].ID)
}

// TestListModelsStopsOnRepeatedCursor guards against an infinite loop if the
// server ever returns a Link header pointing back at the same page.
func TestListModelsStopsOnRepeatedCursor(t *testing.T) {
	var srv *httptest.Server
	calls := 0
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		// Always point "next" at the same absolute URL.
		w.Header().Set("Link", fmt.Sprintf(`<%s/api/models?cursor=loop>; rel="next"`, srv.URL))
		_, _ = w.Write([]byte(`[{"id":"acme/one"}]`))
	}))
	defer srv.Close()

	a := NewAPI(srv.URL, srv.Client(), "")
	list, err := a.ListModels(context.Background(), models.NewModelListOptions())
	require.NoError(t, err)
	// First page ("models?...") then the repeated "cursor=loop" URL once; the
	// third visit is a repeat and breaks the loop.
	assert.Equal(t, 2, calls)
	assert.Len(t, list.Models, 2)
}

// TestListWebhooksPagination proves webhooks follow the same cursor pagination
// as the other list endpoints (the settings endpoint returns a bare array).
func TestListWebhooksPagination(t *testing.T) {
	var srv *httptest.Server
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		assert.Equal(t, "/api/settings/webhooks", r.URL.Path)
		switch r.URL.Query().Get("cursor") {
		case "":
			w.Header().Set("Link", fmt.Sprintf(`<%s/api/settings/webhooks?cursor=page2>; rel="next"`, srv.URL))
			_, _ = w.Write([]byte(`[{"id":"w1"},{"id":"w2"}]`))
		case "page2":
			_, _ = w.Write([]byte(`[{"id":"w3"}]`))
		default:
			t.Fatalf("unexpected cursor %q", r.URL.Query().Get("cursor"))
		}
	}))
	defer srv.Close()

	a := NewAPI(srv.URL, srv.Client(), "")
	hooks, err := a.ListWebhooks(context.Background(), models.NewWebhookListOptions())
	require.NoError(t, err)
	require.Len(t, hooks, 3)
	assert.Equal(t, "w3", hooks[2].ID)
}

func TestListModelsPropagatesError(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusForbidden)
		_, _ = w.Write([]byte(`{"error":"forbidden"}`))
	}))
	defer srv.Close()

	a := NewAPI(srv.URL, srv.Client(), "")
	_, err := a.ListModels(context.Background(), models.NewModelListOptions())
	// The resource layer decides what the refusal means from the status.
	var apiErr *models.APIError
	require.ErrorAs(t, err, &apiErr)
	assert.Equal(t, http.StatusForbidden, apiErr.StatusCode)
	assert.Equal(t, "forbidden", apiErr.Message)
}

// Synthetic: two pages shaped after the Inference Endpoints v2 OpenAPI
// document (EndpointWithStatusList); no live account was checked.
//
// The list nests the model and the status as objects and pages with a
// nextCursor in the body. Decoding them as flat strings failed on any account
// with an endpoint, and stopping after one page dropped the rest.
func TestListInferenceEndpointsPagination(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		assert.Equal(t, "/v2/endpoint/acme", r.URL.Path)
		switch r.URL.Query().Get("cursor") {
		case "":
			_, _ = w.Write([]byte(`{"items":[{"name":"one","type":"authenticated",
				"model":{"repository":"acme/llm","framework":"pytorch","image":{}},
				"status":{"state":"running","url":"https://one.endpoints.huggingface.cloud",
					"createdAt":"2026-01-02T03:04:05Z","updatedAt":"2026-02-03T04:05:06Z"}}],
				"nextCursor":"page2","totalItems":2}`))
		case "page2":
			_, _ = w.Write([]byte(`{"items":[{"name":"two","model":{"repository":"acme/other"},
				"status":{"state":"scaledToZero"}}],"nextCursor":null,"totalItems":2}`))
		default:
			t.Fatalf("unexpected cursor %q", r.URL.Query().Get("cursor"))
		}
	}))
	defer srv.Close()

	a := NewAPI(srv.URL, srv.Client(), "")
	a.endpointsBaseURL = srv.URL
	list, err := a.ListInferenceEndpoints(context.Background(), "acme")
	require.NoError(t, err)
	require.Len(t, list.Endpoints, 2)
	assert.Equal(t, "one", list.Endpoints[0].Name)
	assert.Equal(t, "acme/llm", list.Endpoints[0].Model.Repository)
	assert.Equal(t, "pytorch", list.Endpoints[0].Model.Framework)
	assert.Equal(t, "running", list.Endpoints[0].Status.State)
	assert.Equal(t, "https://one.endpoints.huggingface.cloud", list.Endpoints[0].Status.URL)
	assert.Equal(t, "2026-01-02T03:04:05Z", list.Endpoints[0].Status.CreatedAt)
	assert.Equal(t, "scaledToZero", list.Endpoints[1].Status.State)
}

// Synthetic: a server that keeps answering with the same cursor; no live
// account showed this. The walk must stop with an error, not loop.
func TestListInferenceEndpointsStopsOnRepeatedCursor(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"items":[{"name":"one"}],"nextCursor":"same","totalItems":9}`))
	}))
	defer srv.Close()

	a := NewAPI(srv.URL, srv.Client(), "")
	a.endpointsBaseURL = srv.URL
	_, err := a.ListInferenceEndpoints(context.Background(), "acme")
	require.Error(t, err)
}

// Synthetic: a first page with no items that still names a next page; no live
// account showed this. The cursor alone decides whether to continue, so the
// endpoint on the second page must not be dropped.
func TestListInferenceEndpointsFollowsCursorPastEmptyPage(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Query().Get("cursor") {
		case "":
			_, _ = w.Write([]byte(`{"items":[],"nextCursor":"page2","totalItems":1}`))
		case "page2":
			_, _ = w.Write([]byte(`{"items":[{"name":"late"}],"nextCursor":null,"totalItems":1}`))
		default:
			t.Fatalf("unexpected cursor %q", r.URL.Query().Get("cursor"))
		}
	}))
	defer srv.Close()

	a := NewAPI(srv.URL, srv.Client(), "")
	a.endpointsBaseURL = srv.URL
	list, err := a.ListInferenceEndpoints(context.Background(), "acme")
	require.NoError(t, err)
	require.Len(t, list.Endpoints, 1)
	assert.Equal(t, "late", list.Endpoints[0].Name)
}

// Synthetic: two pages of members linked by an RFC 8288 Link header, as the
// Hub OpenAPI document describes for GET /api/organizations/{name}/members; no
// live account was checked.
func TestListOrgMembersPagination(t *testing.T) {
	var srv *httptest.Server
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		assert.Equal(t, "/api/organizations/acme/members", r.URL.Path)
		switch r.URL.Query().Get("cursor") {
		case "":
			assert.Equal(t, "true", r.URL.Query().Get("includeExternal"))
			assert.Equal(t, "1000", r.URL.Query().Get("limit"))
			w.Header().Set("Link", fmt.Sprintf(`<%s/api/organizations/acme/members?cursor=p2>; rel="next"`, srv.URL))
			_, _ = w.Write([]byte(`[{"_id":"m1","user":"alice","role":"admin"}]`))
		case "p2":
			_, _ = w.Write([]byte(`[{"_id":"m2","user":"bob","role":"read"}]`))
		default:
			t.Fatalf("unexpected cursor %q", r.URL.Query().Get("cursor"))
		}
	}))
	defer srv.Close()

	a := NewAPI(srv.URL, srv.Client(), "")
	members, err := a.ListOrgMembers(context.Background(), "acme")
	require.NoError(t, err)
	require.Len(t, members, 2)
	assert.Equal(t, "alice", members[0].User)
	assert.Equal(t, "bob", members[1].User)
}

// Synthetic: two pages of member tokens, as the Hub OpenAPI document describes
// for GET /api/organizations/{name}/settings/tokens; no live account was
// checked.
func TestListOrgMemberTokensPagination(t *testing.T) {
	var srv *httptest.Server
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		assert.Equal(t, "/api/organizations/acme/settings/tokens", r.URL.Path)
		switch r.URL.Query().Get("cursor") {
		case "":
			assert.Equal(t, "100", r.URL.Query().Get("limit"))
			w.Header().Set("Link", fmt.Sprintf(`<%s/api/organizations/acme/settings/tokens?cursor=bbbbbbbbbbbbbbbbbbbbbbbb>; rel="next"`, srv.URL))
			_, _ = w.Write([]byte(`[{"_id":"t1","role":"read","owner":{"_id":"m1","name":"alice"}}]`))
		case "bbbbbbbbbbbbbbbbbbbbbbbb":
			_, _ = w.Write([]byte(`[{"_id":"t2","role":"write","owner":{"_id":"m2","name":"bob"}}]`))
		default:
			t.Fatalf("unexpected cursor %q", r.URL.Query().Get("cursor"))
		}
	}))
	defer srv.Close()

	a := NewAPI(srv.URL, srv.Client(), "")
	tokens, err := a.ListOrgMemberTokens(context.Background(), "acme")
	require.NoError(t, err)
	require.Len(t, tokens, 2)
	assert.Equal(t, "t1", tokens[0].ID)
	assert.Equal(t, "t2", tokens[1].ID)
}

// Synthetic: the service account list and one account with its tokens, as the
// Hub OpenAPI document describes them; no live account was checked.
func TestServiceAccounts(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/organizations/acme/service-accounts":
			_, _ = w.Write([]byte(`[{"_id":"s1","user":"acme-ci"},{"_id":"s2","user":"acme-eval"}]`))
		case "/api/organizations/acme/service-accounts/s2":
			_, _ = w.Write([]byte(`{"_id":"s2","user":"acme-eval","accessTokens":[{"_id":"t1"}]}`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	a := NewAPI(srv.URL, srv.Client(), "")
	accounts, err := a.ListServiceAccounts(context.Background(), "acme")
	require.NoError(t, err)
	require.Len(t, accounts, 2)
	assert.Equal(t, "acme-ci", accounts[0].User)

	account, err := a.GetServiceAccount(context.Background(), "acme", accounts[1].ID)
	require.NoError(t, err)
	require.Len(t, account.AccessTokens, 1)
	assert.Equal(t, "t1", account.AccessTokens[0].ID)
}

// Synthetic: a server that refuses a plan-gated organization endpoint; no live
// account was checked. The status is what the resource layer reads.
func TestOrgSettingsPropagateStatus(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		assert.Equal(t, "/api/organizations/acme/settings/network-security", r.URL.Path)
		w.WriteHeader(http.StatusForbidden)
		_, _ = w.Write([]byte(`{"error":"requires a Team or Enterprise plan"}`))
	}))
	defer srv.Close()

	a := NewAPI(srv.URL, srv.Client(), "")
	_, err := a.GetOrgNetworkSecurity(context.Background(), "acme")
	var apiErr *models.APIError
	require.ErrorAs(t, err, &apiErr)
	assert.Equal(t, http.StatusForbidden, apiErr.StatusCode)
}

// Synthetic: trusted publishers on a dataset; no live account was checked.
// The repository type and both id segments must land in the path.
func TestListTrustedPublishersPath(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		assert.Equal(t, "/api/datasets/acme/data/settings/trusted-publishers", r.URL.Path)
		_, _ = w.Write([]byte(`[{"_id":"p1","issuerUrl":"https://token.actions.githubusercontent.com","claims":{},"createdAt":"2026-01-01T00:00:00Z"}]`))
	}))
	defer srv.Close()

	a := NewAPI(srv.URL, srv.Client(), "")
	pubs, err := a.ListTrustedPublishers(context.Background(), models.RepoTypeDataset, "acme/data")
	require.NoError(t, err)
	require.Len(t, pubs, 1)
	assert.Equal(t, "p1", pubs[0].ID)
}

// Synthetic: two pages of accepted access requests on a gated model, as the
// Hub OpenAPI document describes; no live account was checked.
func TestListAccessRequestsPagination(t *testing.T) {
	var srv *httptest.Server
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		assert.Equal(t, "/api/models/acme/llm/user-access-request/accepted", r.URL.Path)
		switch r.URL.Query().Get("cursor") {
		case "":
			w.Header().Set("Link", fmt.Sprintf(`<%s/api/models/acme/llm/user-access-request/accepted?cursor=p2>; rel="next"`, srv.URL))
			_, _ = w.Write([]byte(`[{"requestId":"r1","status":"accepted","timestamp":"2026-01-01T00:00:00Z"}]`))
		case "p2":
			_, _ = w.Write([]byte(`[{"requestId":"r2","status":"accepted","timestamp":"2026-01-02T00:00:00Z"}]`))
		default:
			t.Fatalf("unexpected cursor %q", r.URL.Query().Get("cursor"))
		}
	}))
	defer srv.Close()

	a := NewAPI(srv.URL, srv.Client(), "")
	reqs, err := a.ListAccessRequests(context.Background(), models.RepoTypeModel, "acme/llm", models.AccessRequestAccepted)
	require.NoError(t, err)
	require.Len(t, reqs, 2)
	assert.Equal(t, "r2", reqs[1].RequestID)
}

// Synthetic: a server whose next link points back at the page it served; no
// live account showed this. The walk must stop instead of looping.
func TestListAllPagesStopsOnRepeatedLink(t *testing.T) {
	var srv *httptest.Server
	calls := 0
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		w.Header().Set("Link", fmt.Sprintf(`<%s/api/organizations/acme/members?cursor=loop>; rel="next"`, srv.URL))
		_, _ = w.Write([]byte(`[{"_id":"m1"}]`))
	}))
	defer srv.Close()

	a := NewAPI(srv.URL, srv.Client(), "")
	members, err := a.ListOrgMembers(context.Background(), "acme")
	require.NoError(t, err)
	assert.Equal(t, 2, calls)
	assert.Len(t, members, 2)
}

// Measured: unauthenticated GET https://huggingface.co/meta-llama/Llama-3.1-8B/resolve/main/config.json
// and GET https://api.endpoints.huggingface.cloud/v2/endpoint/huggingface,
// 2026-12-03. The Hub names the refusal in X-Error-Code; the Endpoints API
// answers with its own body shape, whose code is a string.
func TestNewAPIError(t *testing.T) {
	gated := &http.Response{
		StatusCode: http.StatusUnauthorized,
		Header: http.Header{
			"X-Error-Code":    []string{"GatedRepo"},
			"X-Error-Message": []string{"Access to model meta-llama/Llama-3.1-8B is restricted."},
		},
		Body: io.NopCloser(strings.NewReader(`{"error":"Access to model meta-llama/Llama-3.1-8B is restricted. You must have access to it and be authenticated to access it. Please log in."}`)),
	}
	e := newAPIError(gated, false)
	assert.Equal(t, http.StatusUnauthorized, e.StatusCode)
	assert.Equal(t, "GatedRepo", e.Code)
	assert.Contains(t, e.Message, "is restricted")
	assert.Equal(t, time.Duration(0), e.RetryAfter)

	endpoints := &http.Response{
		StatusCode: http.StatusUnauthorized,
		Header:     http.Header{},
		Body:       io.NopCloser(strings.NewReader(`{"error":"401 Unauthorized","code":"UNAUTHORIZED"}`)),
	}
	e = newAPIError(endpoints, true)
	assert.Equal(t, "401 Unauthorized", e.Message)
	assert.Equal(t, "API error: 401 Unauthorized (status: 401)", e.Error())

	// Synthetic: a rate-limited answer with a non-JSON body; no target showed
	// a Retry-After header. The raw body is kept only where asked for.
	limited := func() *http.Response {
		return &http.Response{
			StatusCode: http.StatusTooManyRequests,
			Header:     http.Header{"Retry-After": []string{"12"}},
			Body:       io.NopCloser(strings.NewReader("slow down")),
		}
	}
	e = newAPIError(limited(), false)
	assert.Equal(t, 12*time.Second, e.RetryAfter)
	assert.Equal(t, "", e.Message)
	assert.Equal(t, "request failed (status: 429)", e.Error())
	assert.Equal(t, "slow down", newAPIError(limited(), true).Message)
}

// Synthetic: Retry-After forms; the HTTP-date form is not read.
func TestParseRetryAfter(t *testing.T) {
	assert.Equal(t, 30*time.Second, parseRetryAfter("30"))
	assert.Equal(t, time.Duration(0), parseRetryAfter(""))
	assert.Equal(t, time.Duration(0), parseRetryAfter("0"))
	assert.Equal(t, time.Duration(0), parseRetryAfter("-5"))
	assert.Equal(t, time.Duration(0), parseRetryAfter("Wed, 21 Oct 2026 07:28:00 GMT"))
}

// Synthetic: two pages of jobs, as the Hub OpenAPI document describes for GET
// /api/jobs/{namespace}; no live account was checked.
func TestListJobsPagination(t *testing.T) {
	var srv *httptest.Server
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		assert.Equal(t, "/api/jobs/acme", r.URL.Path)
		switch r.URL.Query().Get("cursor") {
		case "":
			w.Header().Set("Link", fmt.Sprintf(`<%s/api/jobs/acme?cursor=p2>; rel="next"`, srv.URL))
			_, _ = w.Write([]byte(`[{"id":"j1","flavor":"cpu-basic","status":{"stage":"RUNNING","message":null}}]`))
		case "p2":
			_, _ = w.Write([]byte(`[{"id":"j2","flavor":"a10g-small","status":{"stage":"COMPLETED","message":null}}]`))
		default:
			t.Fatalf("unexpected cursor %q", r.URL.Query().Get("cursor"))
		}
	}))
	defer srv.Close()

	a := NewAPI(srv.URL, srv.Client(), "")
	jobs, err := a.ListJobs(context.Background(), "acme")
	require.NoError(t, err)
	require.Len(t, jobs, 2)
	assert.Equal(t, "j1", jobs[0].ID)
	assert.Equal(t, "COMPLETED", jobs[1].Status.Stage)
}

// Synthetic: the scheduled job list, which the Hub returns as one array; no
// live account was checked.
func TestListScheduledJobs(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		assert.Equal(t, "/api/scheduled-jobs/acme", r.URL.Path)
		_, _ = w.Write([]byte(`[{"id":"s1","schedule":"@hourly","suspend":false,"concurrency":false,"status":{"lastJob":null,"nextJobRunAt":"2026-12-03T10:00:00.000Z"},"jobSpec":{"flavor":"cpu-basic","environment":{}}}]`))
	}))
	defer srv.Close()

	a := NewAPI(srv.URL, srv.Client(), "")
	jobs, err := a.ListScheduledJobs(context.Background(), "acme")
	require.NoError(t, err)
	require.Len(t, jobs, 1)
	assert.Equal(t, "@hourly", jobs[0].Schedule)
	assert.Nil(t, jobs[0].Status.LastJob)
}

// Synthetic: the detail of a model that was not listed, asked for only the
// fields the detail leaves out by default; no live account was checked.
func TestGetModelExpanded(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		assert.Equal(t, "/api/models/acme/llm", r.URL.Path)
		assert.Equal(t, []string{"baseModels", "resourceGroup"}, r.URL.Query()["expand[]"])
		assert.Empty(t, r.URL.Query().Get("full"))
		_, _ = w.Write([]byte(`{"id":"acme/llm","baseModels":{"relation":"adapter","models":[{"id":"acme/base"}]}}`))
	}))
	defer srv.Close()

	a := NewAPI(srv.URL, srv.Client(), "")
	m, err := a.GetModelExpanded(context.Background(), "acme/llm", []string{"baseModels", "resourceGroup"})
	require.NoError(t, err)
	require.NotNil(t, m.BaseModels)
	assert.Equal(t, "adapter", m.BaseModels.Relation)
}

// Synthetic: the secrets of a Space, shaped after GET
// /api/spaces/{namespace}/{repo}/secrets in the Hub OpenAPI document (an object
// keyed by secret name, without values); no live account was checked.
func TestListSpaceSecrets(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		assert.Equal(t, "/api/spaces/acme/demo/secrets", r.URL.Path)
		_, _ = w.Write([]byte(`{"OPENAI_API_KEY":{"key":"OPENAI_API_KEY","description":"chat backend","updatedAt":"2026-05-01T10:00:00.000Z"},"HF_TOKEN":{"key":"HF_TOKEN"}}`))
	}))
	defer srv.Close()

	a := NewAPI(srv.URL, srv.Client(), "")
	secrets, err := a.ListSpaceSecrets(context.Background(), "acme/demo")
	require.NoError(t, err)
	require.Len(t, secrets, 2)
	assert.Equal(t, "HF_TOKEN", secrets[0].Key)
	assert.Equal(t, "", secrets[0].Description)
	assert.Equal(t, "OPENAI_API_KEY", secrets[1].Key)
	assert.Equal(t, "chat backend", secrets[1].Description)
	assert.Equal(t, "2026-05-01T10:00:00.000Z", secrets[1].UpdatedAt)
}

// Measured: GET https://huggingface.co/api/spaces/hardware, 2026-12-03 (three
// of 21 flavors).
func TestListSpaceHardware(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		assert.Equal(t, "/api/spaces/hardware", r.URL.Path)
		_, _ = w.Write([]byte(`[
			{"name":"cpu-basic","prettyName":"CPU Basic","cpu":"2 vCPU","ram":"16 GB","accelerator":null,"unitCostMicroUSD":0,"unitCostUSD":0,"unitLabel":"minute"},
			{"name":"cpu-upgrade","prettyName":"CPU Upgrade","cpu":"8 vCPU","ram":"32 GB","accelerator":null,"unitCostMicroUSD":500,"unitCostUSD":0.0005,"unitLabel":"minute"},
			{"name":"a100x8","prettyName":"8x Nvidia A100","cpu":"132 vCPU","ram":"1136 GB","accelerator":{"type":"gpu","model":"A100","quantity":"8","vram":"640 GB","manufacturer":"Nvidia"},"unitCostMicroUSD":333333,"unitCostUSD":0.333333,"unitLabel":"minute"}]`))
	}))
	defer srv.Close()

	a := NewAPI(srv.URL, srv.Client(), "")
	flavors, err := a.ListSpaceHardware(context.Background())
	require.NoError(t, err)
	require.Len(t, flavors, 3)
	assert.Equal(t, "cpu-basic", flavors[0].Name)
	require.NotNil(t, flavors[0].UnitCostUSD)
	assert.Equal(t, float64(0), *flavors[0].UnitCostUSD)
	assert.Equal(t, 0.333333, *flavors[2].UnitCostUSD)
	assert.Equal(t, "minute", flavors[2].UnitLabel)
}
