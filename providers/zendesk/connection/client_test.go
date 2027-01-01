// Copyright Mondoo, Inc. 2024, 2027
// SPDX-License-Identifier: BUSL-1.1

package connection

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/llx"
)

type item struct {
	ID int64 `json:"id"`
}

func testConn(srv *httptest.Server) *ZendeskConnection {
	return NewConnectionForEndpoint("acme", srv.URL, BasicAuthHeader("admin@example.com", "tok"), srv.Client())
}

func ids(items []item) []int64 {
	out := make([]int64, len(items))
	for i := range items {
		out[i] = items[i].ID
	}
	return out
}

// Synthetic: cursor pagination as described in
// https://developer.zendesk.com/api-reference/introduction/pagination/
func TestGetListFollowsCursor(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		assert.Equal(t, BasicAuthHeader("admin@example.com", "tok"), r.Header.Get("Authorization"))
		assert.Equal(t, "100", r.URL.Query().Get("page[size]"))
		assert.Equal(t, []string{"agent", "admin"}, r.URL.Query()["role[]"])
		switch r.URL.Query().Get("page[after]") {
		case "":
			_, _ = io.WriteString(w, `{"users":[{"id":1},{"id":2}],"meta":{"has_more":true,"after_cursor":"abc","before_cursor":"x"},"links":{"next":"n"}}`)
		case "abc":
			_, _ = io.WriteString(w, `{"users":[{"id":3}],"meta":{"has_more":false,"after_cursor":"def","before_cursor":"y"},"links":{"next":null}}`)
		default:
			t.Errorf("unexpected cursor %q", r.URL.Query().Get("page[after]"))
		}
	}))
	defer srv.Close()

	q := url.Values{}
	q.Add("role[]", "agent")
	q.Add("role[]", "admin")
	got, err := GetList[item](context.Background(), testConn(srv), "/api/v2/users", q, "users", ListOptions{})
	require.NoError(t, err)
	assert.Equal(t, []int64{1, 2, 3}, ids(got))
}

// Synthetic: offset pagination (next_page) as returned by endpoints that
// ignore page[size]; https://developer.zendesk.com/api-reference/introduction/pagination/
func TestGetListFollowsNextPage(t *testing.T) {
	var srvURL string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Query().Get("page") {
		case "":
			_, _ = io.WriteString(w, `{"clients":[{"id":1}],"next_page":"`+srvURL+`/api/v2/oauth/clients.json?page=2&per_page=1","previous_page":null,"count":2}`)
		case "2":
			_, _ = io.WriteString(w, `{"clients":[{"id":2}],"next_page":null,"previous_page":"p","count":2}`)
		}
	}))
	defer srv.Close()
	srvURL = srv.URL

	got, err := GetList[item](context.Background(), testConn(srv), "/api/v2/oauth/clients", nil, "clients", ListOptions{})
	require.NoError(t, err)
	assert.Equal(t, []int64{1, 2}, ids(got))
}

// Synthetic: an API that keeps answering has_more with the same cursor; no
// target showed this.
func TestGetListStuckCursorIsAnError(t *testing.T) {
	calls := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		_, _ = io.WriteString(w, `{"groups":[{"id":1}],"meta":{"has_more":true,"after_cursor":"same"}}`)
	}))
	defer srv.Close()

	got, err := GetList[item](context.Background(), testConn(srv), "/api/v2/groups", nil, "groups", ListOptions{})
	assert.ErrorIs(t, err, llx.ErrMalformedData, "the rest of the list cannot be reached")
	assert.Nil(t, got)
	assert.Equal(t, 2, calls, "the repeated cursor ends the walk after the second page")
}

// Synthetic: has_more without a cursor; no target showed this.
func TestGetListMissingCursorIsAnError(t *testing.T) {
	calls := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		_, _ = io.WriteString(w, `{"groups":[{"id":1}],"meta":{"has_more":true,"after_cursor":""}}`)
	}))
	defer srv.Close()

	_, err := GetList[item](context.Background(), testConn(srv), "/api/v2/groups", nil, "groups", ListOptions{})
	assert.ErrorIs(t, err, llx.ErrMalformedData)
	assert.Equal(t, 1, calls)

	// The caller asked for one entry and has it, so nothing is missing.
	got, err := GetList[item](context.Background(), testConn(srv), "/api/v2/groups", nil, "groups", ListOptions{MaxItems: 1})
	require.NoError(t, err)
	assert.Len(t, got, 1)
}

// Synthetic: an offset endpoint whose next_page names the same page forever;
// no target showed this.
func TestGetListRepeatedPageIsAnError(t *testing.T) {
	calls := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		_, _ = io.WriteString(w, `{"clients":[{"id":1}],"next_page":"https://x.zendesk.com/api/v2/oauth/clients.json?page=2"}`)
	}))
	defer srv.Close()

	_, err := GetList[item](context.Background(), testConn(srv), "/api/v2/oauth/clients.json", nil, "clients", ListOptions{NoCursor: true})
	assert.ErrorIs(t, err, llx.ErrMalformedData)
	assert.Equal(t, 2, calls)
}

// Synthetic: a cursor endpoint that never runs out of pages.
func TestGetListMaxItems(t *testing.T) {
	calls := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		_, _ = io.WriteString(w, `{"audit_logs":[{"id":1},{"id":2},{"id":3}],"meta":{"has_more":true,"after_cursor":"c`+r.URL.Query().Get("page[after]")+`"}}`)
	}))
	defer srv.Close()

	truncated := false
	got, err := GetList[item](context.Background(), testConn(srv), "/api/v2/audit_logs", nil, "audit_logs",
		ListOptions{MaxItems: 5, Truncated: &truncated})
	require.NoError(t, err)
	assert.Equal(t, []int64{1, 2, 3, 1, 2}, ids(got))
	assert.Equal(t, 2, calls)
	assert.True(t, truncated)
}

// Synthetic: a list that ends exactly at the limit is complete, not truncated.
func TestGetListMaxItemsExactIsNotTruncated(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, `{"audit_logs":[{"id":1},{"id":2}],"meta":{"has_more":false,"after_cursor":"x"}}`)
	}))
	defer srv.Close()

	truncated := false
	got, err := GetList[item](context.Background(), testConn(srv), "/api/v2/audit_logs", nil, "audit_logs",
		ListOptions{MaxItems: 2, Truncated: &truncated})
	require.NoError(t, err)
	assert.Equal(t, []int64{1, 2}, ids(got))
	assert.False(t, truncated)
}

// Synthetic: an endpoint without pagination.
func TestGetListNoCursorLeavesOutPageSize(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		assert.Empty(t, r.URL.Query().Get("page[size]"))
		_, _ = io.WriteString(w, `{"custom_roles":[{"id":7}]}`)
	}))
	defer srv.Close()

	got, err := GetList[item](context.Background(), testConn(srv), "/api/v2/custom_roles", nil, "custom_roles", ListOptions{NoCursor: true})
	require.NoError(t, err)
	assert.Equal(t, []int64{7}, ids(got))
}

// Synthetic: a list key holding an object instead of an array.
func TestGetListMalformed(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, `{"groups":{"id":1}}`)
	}))
	defer srv.Close()

	_, err := GetList[item](context.Background(), testConn(srv), "/api/v2/groups", nil, "groups", ListOptions{})
	require.Error(t, err)
	assert.Equal(t, llx.ErrorKind_ERROR_KIND_MALFORMED_DATA, llx.KindOf(err))
}

func statusServer(status int, header map[string]string, body string) *httptest.Server {
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		for k, v := range header {
			w.Header().Set(k, v)
		}
		w.WriteHeader(status)
		_, _ = io.WriteString(w, body)
	}))
}

// Synthetic: each refusal status of the Zendesk API, served by a test server.
func TestGetClassifiesRefusals(t *testing.T) {
	cases := []struct {
		name   string
		status int
		header map[string]string
		path   string
		body   string
		kind   llx.ErrorKind
		perms  []string
	}{
		// Synthetic: error body shape from
		// https://developer.zendesk.com/api-reference/introduction/requests/
		{"unauthenticated", 401, nil, "/api/v2/users", `{"error":"Couldn't authenticate you"}`, llx.ErrorKind_ERROR_KIND_UNAUTHENTICATED, nil},
		{"forbidden names the scope", 403, nil, "/api/v2/security_settings", `{"error":"Forbidden","description":"You do not have access to this page."}`, llx.ErrorKind_ERROR_KIND_FORBIDDEN, []string{"security:read"}},
		{"forbidden audit log", 403, nil, "/api/v2/audit_logs", `{"error":{"title":"Forbidden","message":"You do not have access"}}`, llx.ErrorKind_ERROR_KIND_FORBIDDEN, []string{"auditlogs:read"}},
		{"server error", 503, nil, "/api/v2/groups", ``, llx.ErrorKind_ERROR_KIND_UNAVAILABLE, nil},
		{"not found stays unclassified", 404, nil, "/api/v2/users/1", `{"error":"RecordNotFound"}`, llx.ErrorKind_ERROR_KIND_UNSPECIFIED, nil},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			srv := statusServer(tc.status, tc.header, tc.body)
			defer srv.Close()
			var out map[string]any
			err := testConn(srv).Get(context.Background(), tc.path, nil, &out)
			require.Error(t, err)
			assert.Equal(t, tc.kind, llx.KindOf(err))
			var lerr *llx.Error
			if tc.perms != nil {
				require.True(t, errors.As(err, &lerr))
				assert.Equal(t, tc.perms, lerr.Permissions)
			}
		})
	}
}

// Synthetic: the 403 envelope Zendesk answers with, "You do not have access to this page."
func TestErrorMessageIsReadable(t *testing.T) {
	srv := statusServer(403, nil, `{"error":"Forbidden","description":"You do not have access to this page."}`)
	defer srv.Close()
	var out map[string]any
	err := testConn(srv).Get(context.Background(), "/api/v2/groups", nil, &out)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "You do not have access to this page.")
}

// Synthetic: a 429 whose Retry-After is above the connection's cap.
func TestTooManyRequestsCarriesRetryAfter(t *testing.T) {
	// A Retry-After above the connection's cap is not waited out.
	srv := statusServer(429, map[string]string{"Retry-After": "93"}, `{"error":"TooManyRequests"}`)
	defer srv.Close()
	var out map[string]any
	err := testConn(srv).Get(context.Background(), "/api/v2/users", nil, &out)
	require.Error(t, err)
	assert.Equal(t, llx.ErrorKind_ERROR_KIND_TOO_MANY_REQUESTS, llx.KindOf(err))
	var lerr *llx.Error
	require.True(t, errors.As(err, &lerr))
	assert.Equal(t, 93*time.Second, lerr.RetryAfter)
}

// Synthetic: a 429 with Retry-After 0, then a success.
func TestTooManyRequestsIsRetried(t *testing.T) {
	calls := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		if calls == 1 {
			w.Header().Set("Retry-After", "0")
			w.WriteHeader(429)
			return
		}
		_, _ = io.WriteString(w, `{"groups":[{"id":1}]}`)
	}))
	defer srv.Close()

	got, err := GetList[item](context.Background(), testConn(srv), "/api/v2/groups", nil, "groups", ListOptions{})
	require.NoError(t, err)
	assert.Equal(t, []int64{1}, ids(got))
	assert.Equal(t, 2, calls)
}

// Synthetic: a 503, then a success.
func TestServiceUnavailableIsRetried(t *testing.T) {
	calls := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		if calls == 1 {
			w.WriteHeader(503)
			return
		}
		_, _ = io.WriteString(w, `{"groups":[{"id":1}]}`)
	}))
	defer srv.Close()

	got, err := GetList[item](context.Background(), testConn(srv), "/api/v2/groups", nil, "groups", ListOptions{})
	require.NoError(t, err)
	assert.Equal(t, []int64{1}, ids(got))
	assert.Equal(t, 2, calls)
}

// Synthetic: a gateway that keeps failing is retried twice, then reported as is.
func TestGatewayTimeoutGivesUp(t *testing.T) {
	calls := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		w.WriteHeader(504)
	}))
	defer srv.Close()

	var out map[string]any
	err := testConn(srv).Get(context.Background(), "/api/v2/groups", nil, &out)
	require.Error(t, err)
	assert.Equal(t, llx.ErrorKind_ERROR_KIND_UNSPECIFIED, llx.KindOf(err))
	assert.Equal(t, 3, calls)
}

// Synthetic: a 500 is not a transient gateway error and is not retried.
func TestInternalServerErrorIsNotRetried(t *testing.T) {
	calls := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		w.WriteHeader(500)
	}))
	defer srv.Close()

	var out map[string]any
	err := testConn(srv).Get(context.Background(), "/api/v2/groups", nil, &out)
	require.Error(t, err)
	assert.Equal(t, 1, calls)
}

// Synthetic: a Retry-After within the budget is waited out before the retry.
func TestTooManyRequestsHonoursRetryAfter(t *testing.T) {
	var first time.Time
	calls := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		if calls == 1 {
			first = time.Now()
			w.Header().Set("Retry-After", "1")
			w.WriteHeader(429)
			return
		}
		assert.GreaterOrEqual(t, time.Since(first), time.Second)
		_, _ = io.WriteString(w, `{}`)
	}))
	defer srv.Close()

	var out map[string]any
	require.NoError(t, testConn(srv).Get(context.Background(), "/api/v2/groups", nil, &out))
	assert.Equal(t, 2, calls)
}

// Synthetic: rate limiting that never lifts stops once the waits would pass
// the connection's budget (2s in tests).
func TestTooManyRequestsGivesUpAfterBudget(t *testing.T) {
	calls := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		w.Header().Set("Retry-After", "1")
		w.WriteHeader(429)
	}))
	defer srv.Close()

	var out map[string]any
	err := testConn(srv).Get(context.Background(), "/api/v2/groups", nil, &out)
	require.Error(t, err)
	assert.Equal(t, llx.ErrorKind_ERROR_KIND_TOO_MANY_REQUESTS, llx.KindOf(err))
	// Two 1s waits fit the 2s budget, a third does not.
	assert.Equal(t, 3, calls)
}

// Synthetic: a response above the body cap is refused, not read into memory.
func TestResponseBodyIsCapped(t *testing.T) {
	old := maxBodyBytes
	maxBodyBytes = 16
	defer func() { maxBodyBytes = old }()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, `{"groups":[{"id":1},{"id":2},{"id":3}]}`)
	}))
	defer srv.Close()

	var out map[string]any
	err := testConn(srv).Get(context.Background(), "/api/v2/groups", nil, &out)
	require.Error(t, err)
	assert.Equal(t, llx.ErrorKind_ERROR_KIND_MALFORMED_DATA, llx.KindOf(err))
}

// Synthetic: a transport error, which carries no HTTP status.
func TestClassifyLeavesTransportErrorsAlone(t *testing.T) {
	err := errors.New("dial tcp: connection refused")
	assert.Same(t, err, Classify(err))
	assert.Equal(t, llx.ErrorKind_ERROR_KIND_UNSPECIFIED, llx.KindOf(Classify(err)))
}

// Synthetic: 404, 403 and a plain error.
func TestIsNotFound(t *testing.T) {
	assert.True(t, IsNotFound(&APIError{StatusCode: 404}))
	assert.False(t, IsNotFound(&APIError{StatusCode: 403}))
	assert.False(t, IsNotFound(errors.New("404")))
}

// Synthetic: API paths with and without a known OAuth scope.
func TestOAuthScope(t *testing.T) {
	assert.Equal(t, "groups:read", OAuthScope("/api/v2/group_memberships"))
	assert.Equal(t, "groups:read", OAuthScope("/api/v2/groups"))
	assert.Equal(t, "users:read", OAuthScope("/api/v2/users/12"))
	assert.Equal(t, "", OAuthScope("/api/v2/tickets"))
}

// Synthetic: a next_page that is not a URL.
func TestNextQueryOffsetBadURL(t *testing.T) {
	bad := "://bad"
	_, ok, err := nextQuery(pageEnvelope{NextPage: &bad}, url.Values{})
	assert.False(t, ok)
	assert.Error(t, err)
}

// Measured: api.zendesk.com responses for an unclaimed subdomain, 2026-12-18.
// The classic API answers 404 with an {"error":{"title","message"}} body; the
// webhooks API answers 401 with an empty body.
func TestUnclaimedSubdomainResponses(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/v2/webhooks" {
			w.WriteHeader(401)
			return
		}
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		w.WriteHeader(404)
		_, _ = io.WriteString(w, `{"error":{"title":"No help desk at mondoo-zendesk-probe-x1.zendesk.com","message":"There is no help desk configured at this address. This means that the address is available and that you can claim it at http://www.zendesk.com/signup"}}`)
	}))
	defer srv.Close()

	var out map[string]any
	err := testConn(srv).Get(context.Background(), "/api/v2/users", nil, &out)
	require.Error(t, err)
	assert.True(t, IsNotFound(err))
	assert.Contains(t, err.Error(), "No help desk at mondoo-zendesk-probe-x1.zendesk.com: There is no help desk")

	err = testConn(srv).Get(context.Background(), "/api/v2/webhooks", nil, &out)
	require.Error(t, err)
	assert.Equal(t, llx.ErrorKind_ERROR_KIND_UNAUTHENTICATED, llx.KindOf(err))
}
