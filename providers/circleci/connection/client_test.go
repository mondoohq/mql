// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package connection

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"go.mondoo.com/mql/llx"
)

// testClient points a real Client at an httptest server. Both base URLs are
// overridden so a test can exercise the runner endpoints through the same
// server as the API v2 ones.
func testClient(srv *httptest.Server) *Client {
	return &Client{
		httpClient:    srv.Client(),
		baseURL:       srv.URL,
		runnerBaseURL: srv.URL,
		token:         "test-token",
	}
}

// Synthetic: every request in this file is answered by a local test server
// with a payload written from CircleCI's OpenAPI document (read 2026-12-16).
// None is a captured response; no target was read.

// TestResponseErrorKinds pins the kind each refusal gets, end to end through
// a real response. A refusal must reach the caller as an error of its kind:
// a 403 read as "nothing there" reports data that was never read.
func TestResponseErrorKinds(t *testing.T) {
	cases := []struct {
		status int
		want   llx.ErrorKind
	}{
		{http.StatusUnauthorized, llx.ErrorKind_ERROR_KIND_UNAUTHENTICATED},
		{http.StatusForbidden, llx.ErrorKind_ERROR_KIND_FORBIDDEN},
		{http.StatusNotFound, llx.ErrorKind_ERROR_KIND_NOT_FOUND},
		{http.StatusTooManyRequests, llx.ErrorKind_ERROR_KIND_TOO_MANY_REQUESTS},
		{http.StatusInternalServerError, llx.ErrorKind_ERROR_KIND_UNAVAILABLE},
		{http.StatusBadGateway, llx.ErrorKind_ERROR_KIND_UNAVAILABLE},
		// a status with no kind of its own stays unclassified
		{http.StatusBadRequest, llx.ErrorKind_ERROR_KIND_UNSPECIFIED},
	}

	for _, tc := range cases {
		t.Run(http.StatusText(tc.status), func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.WriteHeader(tc.status)
				_, _ = io.WriteString(w, `{"message":"denied"}`)
			}))
			defer srv.Close()

			_, err := testClient(srv).GetMe(context.Background())
			if err == nil {
				t.Fatalf("expected an error for status %d", tc.status)
			}
			if got := llx.KindOf(err); got != tc.want {
				t.Fatalf("status %d: expected kind %v, got %v (%v)", tc.status, tc.want, got, err)
			}
			var apiErr *APIError
			if !errors.As(err, &apiErr) || apiErr.StatusCode != tc.status {
				t.Fatalf("status %d: expected the APIError to be kept, got %v", tc.status, err)
			}
			if got := IsForbidden(err); got != (tc.status == http.StatusForbidden) {
				t.Fatalf("status %d: IsForbidden = %v", tc.status, got)
			}
			if got := IsNotFound(err); got != (tc.status == http.StatusNotFound) {
				t.Fatalf("status %d: IsNotFound = %v", tc.status, got)
			}
		})
	}
}

// TestUnauthenticatedStopsTheAsset pins the scope of a rejected token: every
// later call fails the same way, so the runtime may stop asking. A 403 is
// about one record and must not carry that scope.
func TestUnauthenticatedStopsTheAsset(t *testing.T) {
	scopeOf := func(status int) llx.ErrorScope {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(status)
		}))
		defer srv.Close()
		_, err := testClient(srv).GetMe(context.Background())
		var e *llx.Error
		if !errors.As(err, &e) {
			t.Fatalf("status %d: expected an *llx.Error, got %v", status, err)
		}
		return e.Scope
	}
	if got := scopeOf(http.StatusUnauthorized); got != llx.ErrorScope_ERROR_SCOPE_ASSET {
		t.Fatalf("401: expected the asset scope, got %v", got)
	}
	if got := scopeOf(http.StatusForbidden); got == llx.ErrorScope_ERROR_SCOPE_ASSET {
		t.Fatal("403: must not carry the asset scope")
	}
}

// TestTooManyRequestsCarriesRetryAfter pins the hint a rate-limited answer
// gives. A header that is absent or not a number of seconds gives none.
func TestTooManyRequestsCarriesRetryAfter(t *testing.T) {
	cases := []struct {
		name   string
		header string
		want   time.Duration
	}{
		{"seconds", "7", 7 * time.Second},
		{"absent", "", 0},
		{"not a number", "soon", 0},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if tc.header != "" {
					w.Header().Set("Retry-After", tc.header)
				}
				w.WriteHeader(http.StatusTooManyRequests)
			}))
			defer srv.Close()

			_, err := testClient(srv).GetMe(context.Background())
			var e *llx.Error
			if !errors.As(err, &e) {
				t.Fatalf("expected an *llx.Error, got %v", err)
			}
			if got := e.RetryAfter; got != tc.want {
				t.Fatalf("expected retry after %v, got %v", tc.want, got)
			}
		})
	}
}

// TestTransportErrorIsUnavailable drives a real request against a closed
// listener, so the error is the genuine net.Error the http client produces.
// It has nothing to do with permissions and must not read as a refusal.
func TestTransportErrorIsUnavailable(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	c := testClient(srv)
	c.httpClient = &http.Client{Timeout: 5 * time.Second}
	srv.Close()

	_, err := c.GetMe(context.Background())
	if err == nil {
		t.Fatal("expected a transport error against a closed listener")
	}
	var netErr net.Error
	if !errors.As(err, &netErr) {
		t.Fatalf("expected a net.Error, got %T: %v", err, err)
	}
	var apiErr *APIError
	if errors.As(err, &apiErr) {
		t.Fatalf("a transport failure must not carry an APIError, got status %d", apiErr.StatusCode)
	}
	if got := llx.KindOf(err); got != llx.ErrorKind_ERROR_KIND_UNAVAILABLE {
		t.Fatalf("expected unavailable, got %v", got)
	}
	if IsForbidden(err) || IsNotFound(err) {
		t.Fatalf("a transport failure must not read as a refusal: %v", err)
	}
}

// TestMalformedAnswerIsClassified covers an answer that is not JSON, such as
// the HTML page of a proxy.
func TestMalformedAnswerIsClassified(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, `<html>gateway</html>`)
	}))
	defer srv.Close()

	_, err := testClient(srv).GetMe(context.Background())
	if got := llx.KindOf(err); got != llx.ErrorKind_ERROR_KIND_MALFORMED_DATA {
		t.Fatalf("expected malformed data, got %v (%v)", got, err)
	}
}

// TestCollaborationsReadsOnce covers the shared organization list: resolving
// organizations by id scans it, so several lookups must cost one request,
// and a failed read must not be kept as the answer.
func TestCollaborationsReadsOnce(t *testing.T) {
	var calls int
	fail := true
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		if r.URL.Path != "/me/collaborations" {
			t.Errorf("unexpected path %q", r.URL.Path)
		}
		if fail {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		_, _ = io.WriteString(w, `[{"id":"00000000-0000-0000-0000-000000000001","vcs-type":"github","name":"example-org","slug":"gh/example-org"}]`)
	}))
	defer srv.Close()
	c := testClient(srv)

	if _, err := c.Collaborations(context.Background()); err == nil {
		t.Fatal("expected the first read to fail")
	}
	fail = false
	for i := 0; i < 3; i++ {
		orgs, err := c.Collaborations(context.Background())
		if err != nil {
			t.Fatalf("Collaborations: %v", err)
		}
		if len(orgs) != 1 || orgs[0].OrgSlug() != "gh/example-org" {
			t.Fatalf("unexpected organizations: %+v", orgs)
		}
	}
	if calls != 2 {
		t.Fatalf("expected 2 requests (one failed, one kept), got %d", calls)
	}
}

// TestListOrgProjectNames pins the insights read that project discovery
// joins with the pipeline walk. A null all_projects reads as no names.
func TestListOrgProjectNames(t *testing.T) {
	cases := []struct {
		name    string
		payload string
		want    []string
	}{
		{"names", `{"all_projects":["api","web"],"org_data":{}}`, []string{"api", "web"}},
		{"null", `{"all_projects":null}`, nil},
		{"absent", `{}`, nil},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if want := "/insights/gh/example-org/summary"; r.URL.Path != want {
					t.Errorf("expected path %q, got %q", want, r.URL.Path)
				}
				_, _ = io.WriteString(w, tc.payload)
			}))
			defer srv.Close()

			got, err := testClient(srv).ListOrgProjectNames(context.Background(), "gh/example-org")
			if err != nil {
				t.Fatalf("ListOrgProjectNames: %v", err)
			}
			if fmt.Sprint(got) != fmt.Sprint(tc.want) {
				t.Fatalf("expected %v, got %v", tc.want, got)
			}
		})
	}
}

// TestVcsSlugPrefix pins the vcs_type to slug-prefix mapping. Every project
// and context lookup addresses CircleCI by a slug built from this prefix, so
// a wrong mapping does not fail: it discovers zero projects.
func TestVcsSlugPrefix(t *testing.T) {
	cases := []struct {
		name    string
		vcsType string
		want    string
	}{
		{"github", "github", "gh"},
		{"bitbucket", "bitbucket", "bb"},
		{"circleci native", "circleci", "circleci"},
		{"already abbreviated github", "gh", "gh"},
		{"already abbreviated bitbucket", "bb", "bb"},
		{"unknown vcs passes through", "gitlab", "gitlab"},
		{"empty", "", ""},
		// the mapping is exact, not case-insensitive; a mixed-case vcs_type
		// would pass through rather than silently mapping to gh
		{"mixed case is not mapped", "GitHub", "GitHub"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := VcsSlugPrefix(tc.vcsType); got != tc.want {
				t.Fatalf("VcsSlugPrefix(%q): expected %q, got %q", tc.vcsType, tc.want, got)
			}
		})
	}
}

// TestListProjectEnvVarsWalksPageTokens covers the paginated read end to
// end: the page-token parameter is threaded onto the next request, every
// page's records are accumulated, and an empty next_page_token terminates
// the walk. The guard against an endpoint that re-issues a token it already
// handed out lives in the resources package (pageWalker) and is tested
// there.
func TestListProjectEnvVarsWalksPageTokens(t *testing.T) {
	const projectSlug = "gh/example-org/example-project"

	var calls int
	var seenTokens []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		if got := r.Header.Get("Circle-Token"); got != "test-token" {
			t.Errorf("missing/incorrect Circle-Token header: %q", got)
		}
		if want := "/project/" + projectSlug + "/envvar"; r.URL.Path != want {
			t.Errorf("expected path %q, got %q", want, r.URL.Path)
		}
		token := r.URL.Query().Get("page-token")
		seenTokens = append(seenTokens, token)

		w.Header().Set("Content-Type", "application/json")
		switch token {
		case "":
			_, _ = io.WriteString(w, `{"items":[{"name":"FIRST"},{"name":"SECOND"}],"next_page_token":"page-b"}`)
		case "page-b":
			_, _ = io.WriteString(w, `{"items":[{"name":"THIRD"}],"next_page_token":"page-c"}`)
		case "page-c":
			// an empty token terminates the walk
			_, _ = io.WriteString(w, `{"items":[{"name":"FOURTH"}],"next_page_token":""}`)
		default:
			t.Errorf("unexpected page token: %q", token)
			_, _ = io.WriteString(w, `{"items":[],"next_page_token":""}`)
		}
	}))
	defer srv.Close()

	client := testClient(srv)

	// mirrors the production walk in resources/project.go
	var names []string
	pageToken := ""
	for {
		resp, err := client.ListProjectEnvVars(context.Background(), projectSlug, pageToken)
		if err != nil {
			t.Fatalf("ListProjectEnvVars: %v", err)
		}
		for _, v := range resp.Items {
			names = append(names, v.Name)
		}
		if resp.NextPageToken == "" {
			break
		}
		pageToken = resp.NextPageToken
	}

	if calls != 3 {
		t.Fatalf("expected 3 page requests, got %d", calls)
	}
	wantTokens := []string{"", "page-b", "page-c"}
	if fmt.Sprint(seenTokens) != fmt.Sprint(wantTokens) {
		t.Fatalf("expected page tokens %v, got %v", wantTokens, seenTokens)
	}
	want := []string{"FIRST", "SECOND", "THIRD", "FOURTH"}
	if fmt.Sprint(names) != fmt.Sprint(want) {
		t.Fatalf("expected %v, got %v", want, names)
	}
}

// TestListProjectEnvVarsOmitsEmptyPageToken pins the first-page request: an
// empty token must not be sent as page-token=, which some endpoints treat as
// an invalid cursor rather than "start at the beginning".
func TestListProjectEnvVarsOmitsEmptyPageToken(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if _, ok := r.URL.Query()["page-token"]; ok {
			t.Errorf("page-token must be omitted on the first request, got %q", r.URL.RawQuery)
		}
		_, _ = io.WriteString(w, `{"items":[{"name":"ONLY"}],"next_page_token":""}`)
	}))
	defer srv.Close()

	resp, err := testClient(srv).ListProjectEnvVars(context.Background(), "gh/example-org/example-project", "")
	if err != nil {
		t.Fatalf("ListProjectEnvVars: %v", err)
	}
	if len(resp.Items) != 1 || resp.Items[0].Name != "ONLY" {
		t.Fatalf("expected one item named ONLY, got %+v", resp.Items)
	}
	if resp.NextPageToken != "" {
		t.Fatalf("expected an empty next_page_token, got %q", resp.NextPageToken)
	}
}

// TestListPipelinesSendsOrgSlug pins the query parameters of the endpoint
// project discovery depends on. A wrong parameter name is answered with a
// valid empty page, so the failure mode is discovering nothing.
func TestListPipelinesSendsOrgSlug(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		if got := q.Get("org-slug"); got != "gh/example-org" {
			t.Errorf("expected org-slug gh/example-org, got %q", got)
		}
		if got := q.Get("page-token"); got != "page-b" {
			t.Errorf("expected page-token page-b, got %q", got)
		}
		_, _ = io.WriteString(w, `{"items":[{"id":"00000000-0000-0000-0000-000000000001","project_slug":"gh/example-org/example-project"}],"next_page_token":""}`)
	}))
	defer srv.Close()

	resp, err := testClient(srv).ListPipelines(context.Background(), "gh/example-org", "page-b")
	if err != nil {
		t.Fatalf("ListPipelines: %v", err)
	}
	if len(resp.Items) != 1 || resp.Items[0].ProjectSlug != "gh/example-org/example-project" {
		t.Fatalf("expected one pipeline carrying a project_slug, got %+v", resp.Items)
	}
}

// TestListContextsSendsOwnerParams pins the owner-id/owner-type pair. The
// endpoint requires both, and an omitted owner-type is rejected rather than
// defaulted.
func TestListContextsSendsOwnerParams(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		if got := q.Get("owner-id"); got != "00000000-0000-0000-0000-000000000009" {
			t.Errorf("unexpected owner-id: %q", got)
		}
		if got := q.Get("owner-type"); got != "organization" {
			t.Errorf("expected owner-type organization, got %q", got)
		}
		_, _ = io.WriteString(w, `{"items":[{"id":"00000000-0000-0000-0000-00000000000a","name":"example-context","created_at":"2026-01-02T03:04:05Z"}],"next_page_token":""}`)
	}))
	defer srv.Close()

	resp, err := testClient(srv).ListContexts(context.Background(), "00000000-0000-0000-0000-000000000009", "")
	if err != nil {
		t.Fatalf("ListContexts: %v", err)
	}
	if len(resp.Items) != 1 || resp.Items[0].Name != "example-context" {
		t.Fatalf("expected one context named example-context, got %+v", resp.Items)
	}
}

// TestGetProjectSettingsUnwrapsAdvanced covers the one accessor that reshapes
// its response: the advanced block is returned unwrapped, and every project
// posture field reads through it.
func TestGetProjectSettingsUnwrapsAdvanced(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if want := "/project/gh/example-org/example-project/settings"; r.URL.Path != want {
			t.Errorf("expected path %q, got %q", want, r.URL.Path)
		}
		_, _ = io.WriteString(w, `{"advanced":{"forks_receive_secret_env_vars":false,"disable_ssh":true}}`)
	}))
	defer srv.Close()

	got, err := testClient(srv).GetProjectSettings(context.Background(), "gh/example-org/example-project")
	if err != nil {
		t.Fatalf("GetProjectSettings: %v", err)
	}
	if got.ForksReceiveSecretEnvVars == nil || *got.ForksReceiveSecretEnvVars != false {
		t.Fatalf("forks_receive_secret_env_vars: expected a reported false, got %v", got.ForksReceiveSecretEnvVars)
	}
	if got.DisableSsh == nil || *got.DisableSsh != true {
		t.Fatalf("disable_ssh: expected true, got %v", got.DisableSsh)
	}
	// a flag the response omitted must stay null rather than reading false
	if got.BuildForkPrs != nil {
		t.Fatalf("build_fork_prs was not in the response and must stay nil, got %v", *got.BuildForkPrs)
	}
}

// TestListRunnerResourceClassesUsesRunnerBaseURL pins the second host. The
// runner API is served from a different base URL, so a call routed to the
// API v2 host would 404 and report no runners.
func TestListRunnerResourceClassesUsesRunnerBaseURL(t *testing.T) {
	var hits int
	runnerSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits++
		if r.URL.Path != "/runner/resource" {
			t.Errorf("unexpected runner path: %q", r.URL.Path)
		}
		if got := r.URL.Query().Get("namespace"); got != "example-org" {
			t.Errorf("expected namespace example-org, got %q", got)
		}
		_, _ = io.WriteString(w, `{"items":[{"id":"00000000-0000-0000-0000-00000000000b","resource_class":"example-org/example-class","description":"example"}]}`)
	}))
	defer runnerSrv.Close()

	apiSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Errorf("runner call must not reach the api v2 host: %q", r.URL.Path)
	}))
	defer apiSrv.Close()

	c := &Client{
		httpClient:    runnerSrv.Client(),
		baseURL:       apiSrv.URL,
		runnerBaseURL: runnerSrv.URL,
		token:         "test-token",
	}

	resp, err := c.ListRunnerResourceClasses(context.Background(), "example-org")
	if err != nil {
		t.Fatalf("ListRunnerResourceClasses: %v", err)
	}
	if hits != 1 {
		t.Fatalf("expected 1 request to the runner host, got %d", hits)
	}
	if len(resp.Items) != 1 || resp.Items[0].ResourceClass != "example-org/example-class" {
		t.Fatalf("unexpected resource classes: %+v", resp.Items)
	}
}

// TestAPIErrorMessage keeps the error text useful and bounded: a 403 without
// its path leaves the reader guessing which endpoint refused, and a large
// body must not become the message.
func TestAPIErrorMessage(t *testing.T) {
	big := strings.Repeat("z", 4*maxErrorMessageBytes)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusForbidden)
		if r.URL.Path == "/me" {
			_, _ = io.WriteString(w, `{"message":"denied"}`)
			return
		}
		_, _ = io.WriteString(w, big)
	}))
	defer srv.Close()
	c := testClient(srv)

	_, err := c.GetMe(context.Background())
	for _, want := range []string{"403", "/me", "denied"} {
		if !strings.Contains(err.Error(), want) {
			t.Fatalf("error message %q is missing %q", err.Error(), want)
		}
	}

	_, err = c.GetProject(context.Background(), "gh/example-org/example-project")
	if n := strings.Count(err.Error(), "z"); n > maxErrorMessageBytes {
		t.Fatalf("expected at most %d bytes of the body in the message, got %d", maxErrorMessageBytes, n)
	}
}

// TestOIDCClaimsPaths pins the two claims endpoints. A project read sent to
// the organization path would report the organization's claims as the
// project's override.
// Synthetic: from https://circleci.com/docs/api/v2/ (getOrgClaims, getProjectClaims).
func TestOIDCClaimsPaths(t *testing.T) {
	const orgID = "9f0b6c4e-0000-4000-8000-000000000001"
	const projectID = "1c2d3e4f-0000-4000-8000-000000000002"
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/org/" + orgID + "/oidc-custom-claims":
			_, _ = io.WriteString(w, `{"org_id":"`+orgID+`","audience":["org-aud"],"ttl":"2h"}`)
		case "/org/" + orgID + "/project/" + projectID + "/oidc-custom-claims":
			_, _ = io.WriteString(w, `{"org_id":"`+orgID+`","project_id":"`+projectID+`"}`)
		default:
			t.Errorf("unexpected path %q", r.URL.Path)
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()
	c := testClient(srv)

	org, err := c.GetOrgOIDCClaims(context.Background(), orgID)
	if err != nil {
		t.Fatalf("GetOrgOIDCClaims: %v", err)
	}
	if len(org.Audience) != 1 || org.Audience[0] != "org-aud" || org.TTL != "2h" {
		t.Fatalf("org claims: got %+v", org)
	}

	proj, err := c.GetProjectOIDCClaims(context.Background(), orgID, projectID)
	if err != nil {
		t.Fatalf("GetProjectOIDCClaims: %v", err)
	}
	// a project without an override returns neither claim; both stay unset
	if proj.Audience != nil || proj.TTL != "" {
		t.Fatalf("project claims: expected no override, got %+v", proj)
	}
}
