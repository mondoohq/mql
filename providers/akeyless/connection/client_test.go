// Copyright Mondoo, Inc. 2024, 2027
// SPDX-License-Identifier: BUSL-1.1

package connection

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/llx"
)

// recordingServer answers each command with the next answer in its list and
// records every request body.
type recordingServer struct {
	answers  map[string][]string
	requests map[string][]map[string]any
}

func newRecordingServer(t *testing.T, answers map[string][]string) (*recordingServer, *Client) {
	t.Helper()
	rs := &recordingServer{answers: answers, requests: map[string][]map[string]any{}}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		cmd := r.URL.Path[1:]
		body, _ := io.ReadAll(r.Body)
		var req map[string]any
		_ = json.Unmarshal(body, &req)
		rs.requests[cmd] = append(rs.requests[cmd], req)
		list := rs.answers[cmd]
		if len(list) == 0 {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		answer := list[0]
		if len(list) > 1 {
			rs.answers[cmd] = list[1:]
		}
		_, _ = w.Write([]byte(answer))
	}))
	t.Cleanup(srv.Close)
	return rs, NewClient(srv.URL+"/", srv.Client())
}

func TestAuthenticate(t *testing.T) {
	// Synthetic: from https://github.com/akeylesslabs/akeyless-go/blob/master/docs/Auth.md
	// and AuthOutput.md
	rs, c := newRecordingServer(t, map[string][]string{
		"auth":       {`{"token": "t-abc"}`},
		"list-roles": {`{"roles": []}`},
	})
	require.NoError(t, c.Authenticate(context.Background(), "p-id", "key"))
	assert.Equal(t, "t-abc", c.token)
	require.Len(t, rs.requests["auth"], 1)
	assert.Equal(t, map[string]any{"access-type": "access_key", "access-id": "p-id", "access-key": "key"}, rs.requests["auth"][0])

	_, err := c.ListRoles(context.Background())
	require.NoError(t, err)
	assert.Equal(t, "t-abc", rs.requests["list-roles"][0]["token"], "list calls carry the token")
}

func TestAuthenticateNoToken(t *testing.T) {
	// Synthetic: a 200 answer without a token must not leave an empty token.
	_, c := newRecordingServer(t, map[string][]string{"auth": {`{}`}})
	err := c.Authenticate(context.Background(), "p-id", "key")
	require.Error(t, err)
	assert.Contains(t, err.Error(), "no token")
}

func TestListPagination(t *testing.T) {
	// Synthetic: from https://github.com/akeylesslabs/akeyless-go/blob/master/docs/ListRolesOutput.md
	// (next_page) and ListRoles.md (pagination-token).
	rs, c := newRecordingServer(t, map[string][]string{
		"list-roles": {
			`{"roles": [{"role_name": "/a"}], "next_page": "p2"}`,
			`{"roles": [{"role_name": "/b"}], "next_page": ""}`,
		},
	})
	c.token = "t"
	roles, err := c.ListRoles(context.Background())
	require.NoError(t, err)
	require.Len(t, roles, 2)
	assert.Equal(t, "/b", roles[1].Name)
	require.Len(t, rs.requests["list-roles"], 2)
	assert.NotContains(t, rs.requests["list-roles"][0], "pagination-token")
	assert.Equal(t, "p2", rs.requests["list-roles"][1]["pagination-token"])
}

func TestListPaginationStuckCursor(t *testing.T) {
	// Synthetic: a server that repeats its pagination token must not loop.
	_, c := newRecordingServer(t, map[string][]string{
		"list-targets": {`{"targets": [{"target_name": "/t"}], "next_page": "same"}`},
	})
	_, err := c.ListTargets(context.Background())
	require.Error(t, err)
	assert.Contains(t, err.Error(), "cursor \"same\" repeated")
}

func TestListItemsFromRoot(t *testing.T) {
	// Synthetic: from https://github.com/akeylesslabs/akeyless-go/blob/master/docs/ListItems.md
	rs, c := newRecordingServer(t, map[string][]string{
		"list-items": {`{"items": [{"item_name": "/s", "item_type": "STATIC_SECRET"}]}`},
	})
	items, err := c.ListItems(context.Background())
	require.NoError(t, err)
	require.Len(t, items, 1)
	assert.Equal(t, "/", rs.requests["list-items"][0]["path"])
	assert.Equal(t, "enabled", rs.requests["list-items"][0]["auto-pagination"],
		"without auto-pagination the API answers only the first 1000 items")
}

func TestListPaginationCycle(t *testing.T) {
	// Synthetic: a server that cycles between two tokens must not loop,
	// even though no token repeats its predecessor.
	rs, c := newRecordingServer(t, map[string][]string{
		"list-roles": {
			`{"roles": [{"role_name": "/a"}], "next_page": "p1"}`,
			`{"roles": [{"role_name": "/b"}], "next_page": "p2"}`,
			`{"roles": [{"role_name": "/c"}], "next_page": "p1"}`,
		},
	})
	_, err := c.ListRoles(context.Background())
	require.Error(t, err)
	assert.Contains(t, err.Error(), "cursor \"p1\" repeated")
	assert.Len(t, rs.requests["list-roles"], 3)
}

// statusServer answers each request with the next status of its list; the
// last status repeats. A 200 answers with an empty gateway list.
func statusServer(t *testing.T, statuses []int, header http.Header) (*Client, *int, *[]time.Duration) {
	t.Helper()
	calls := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		status := statuses[min(calls, len(statuses)-1)]
		calls++
		for k, v := range header {
			w.Header()[k] = v
		}
		w.WriteHeader(status)
		if status == http.StatusOK {
			_, _ = w.Write([]byte(`{"clusters": [{"cluster_name": "gw"}]}`))
		}
	}))
	t.Cleanup(srv.Close)
	c := NewClient(srv.URL, srv.Client())
	waits := []time.Duration{}
	c.retry.sleep = func(_ context.Context, d time.Duration) error {
		waits = append(waits, d)
		return nil
	}
	return c, &calls, &waits
}

func TestRetryRateLimitThenOK(t *testing.T) {
	// Synthetic: a 429 with Retry-After is retried after the named delay.
	c, calls, waits := statusServer(t, []int{429, 200}, http.Header{"Retry-After": {"3"}})
	gws, err := c.ListGateways(context.Background())
	require.NoError(t, err)
	require.Len(t, gws, 1)
	assert.Equal(t, 2, *calls)
	assert.Equal(t, []time.Duration{3 * time.Second}, *waits)
}

func TestRetryServerErrorThenOK(t *testing.T) {
	// Synthetic: a 503 is retried with exponential backoff.
	c, calls, waits := statusServer(t, []int{503, 502, 200}, nil)
	_, err := c.ListGateways(context.Background())
	require.NoError(t, err)
	assert.Equal(t, 3, *calls)
	assert.Equal(t, []time.Duration{time.Second, 2 * time.Second}, *waits)
}

func TestRetryServerErrorGivesUp(t *testing.T) {
	// Synthetic: a 504 that persists is retried twice, then reported.
	c, calls, _ := statusServer(t, []int{504}, nil)
	_, err := c.ListGateways(context.Background())
	var apiErr *APIError
	require.ErrorAs(t, err, &apiErr)
	assert.Equal(t, http.StatusGatewayTimeout, apiErr.StatusCode)
	assert.Equal(t, 3, *calls)
}

func TestRetryRateLimitGivesUpAtCap(t *testing.T) {
	// Synthetic: a 429 that persists stops once the waits would pass 60s.
	c, calls, waits := statusServer(t, []int{429}, http.Header{"Retry-After": {"25"}})
	_, err := c.ListGateways(context.Background())
	var apiErr *APIError
	require.ErrorAs(t, err, &apiErr)
	assert.Equal(t, http.StatusTooManyRequests, apiErr.StatusCode)
	assert.Equal(t, []time.Duration{25 * time.Second, 25 * time.Second}, *waits)
	assert.Equal(t, 3, *calls)
}

func TestNoRetryOnRefusal(t *testing.T) {
	// Synthetic: a 403 and a 500 are not retried.
	for _, status := range []int{403, 500} {
		c, calls, _ := statusServer(t, []int{status, 200}, nil)
		_, err := c.ListGateways(context.Background())
		require.Error(t, err, "status %d", status)
		assert.Equal(t, 1, *calls, "status %d", status)
	}
}

func TestParseRetryAfter(t *testing.T) {
	// Synthetic: seconds, an HTTP date, and values that name no delay.
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	assert.Equal(t, 5*time.Second, parseRetryAfter("5", now))
	assert.Equal(t, 10*time.Second, parseRetryAfter("Thu, 01 Jan 2026 00:00:10 GMT", now))
	assert.Equal(t, time.Duration(0), parseRetryAfter("Wed, 31 Dec 2025 23:59:00 GMT", now))
	assert.Equal(t, time.Duration(0), parseRetryAfter("0", now))
	assert.Equal(t, time.Duration(0), parseRetryAfter("soon", now))
}

func TestResponseTooLarge(t *testing.T) {
	// Synthetic: an answer over the size bound is an error, not a truncated
	// decode.
	_, c := newRecordingServer(t, map[string][]string{"list-gateways": {`{"clusters": [{"cluster_name": "a-long-name"}]}`}})
	c.maxBody = 16
	_, err := c.ListGateways(context.Background())
	require.ErrorIs(t, err, ErrResponseTooLarge)
	c.maxBody = 1024
	_, err = c.ListGateways(context.Background())
	require.NoError(t, err)
}

func TestMalformedAnswer(t *testing.T) {
	// Synthetic: an answer that is not JSON is malformed data.
	_, c := newRecordingServer(t, map[string][]string{"list-gateways": {`<html>`}})
	_, err := c.ListGateways(context.Background())
	require.Error(t, err)
	assert.Equal(t, llx.ErrorKind_ERROR_KIND_MALFORMED_DATA, llx.KindOf(err))
}

func TestClassify(t *testing.T) {
	// Synthetic: status codes the API answers refusals with.
	cases := []struct {
		status int
		want   llx.ErrorKind
	}{
		{http.StatusUnauthorized, llx.ErrorKind_ERROR_KIND_UNAUTHENTICATED},
		{http.StatusForbidden, llx.ErrorKind_ERROR_KIND_FORBIDDEN},
		{http.StatusTooManyRequests, llx.ErrorKind_ERROR_KIND_TOO_MANY_REQUESTS},
		{http.StatusBadGateway, llx.ErrorKind_ERROR_KIND_UNSPECIFIED},
		{http.StatusServiceUnavailable, llx.ErrorKind_ERROR_KIND_UNAVAILABLE},
		{http.StatusBadRequest, llx.ErrorKind_ERROR_KIND_UNSPECIFIED},
	}
	for _, tc := range cases {
		err := Classify(&APIError{StatusCode: tc.status, Command: "list-roles"})
		assert.Equal(t, tc.want, llx.KindOf(err), "status %d", tc.status)
	}

	// Synthetic: a refused token fails every later call, so the error
	// covers the whole asset; a 403 covers only the one field.
	var lerr *llx.Error
	require.ErrorAs(t, Classify(&APIError{StatusCode: http.StatusUnauthorized}), &lerr)
	assert.Equal(t, llx.ErrorScope_ERROR_SCOPE_ASSET, lerr.Scope)
	require.ErrorAs(t, Classify(&APIError{StatusCode: http.StatusForbidden}), &lerr)
	assert.NotEqual(t, llx.ErrorScope_ERROR_SCOPE_ASSET, lerr.Scope)

	// Synthetic: a transport error is not a refusal.
	transport := errors.New("dial tcp: connection refused")
	assert.Equal(t, transport, Classify(transport))
}

func TestRetryAfter(t *testing.T) {
	// Synthetic: a 429 with Retry-After carries the delay.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Retry-After", "7")
		w.WriteHeader(http.StatusTooManyRequests)
		_, _ = w.Write([]byte(`{"error": "rate limit"}`))
	}))
	defer srv.Close()
	c := NewClient(srv.URL, srv.Client())
	c.retry.sleep = func(context.Context, time.Duration) error { return nil }
	_, err := c.ListGateways(context.Background())
	var apiErr *APIError
	require.ErrorAs(t, err, &apiErr)
	assert.Equal(t, 7*time.Second, apiErr.RetryAfter)
	assert.Equal(t, "rate limit", apiErr.Message)
	assert.Equal(t, llx.ErrorKind_ERROR_KIND_TOO_MANY_REQUESTS, llx.KindOf(Classify(err)))
}

func TestErrorMessage(t *testing.T) {
	// Synthetic: the error envelope, a message envelope, and plain text.
	assert.Equal(t, "denied", errorMessage([]byte(`{"error": "denied"}`)))
	assert.Equal(t, "nope", errorMessage([]byte(`{"message": "nope"}`)))
	assert.Equal(t, "bad gateway", errorMessage([]byte("bad gateway\n")))
	long := make([]byte, 500)
	for i := range long {
		long[i] = 'x'
	}
	assert.Len(t, errorMessage(long), 200)
}

// randomToken returns a fresh random token, so no token-shaped literal sits
// in the test source.
func randomToken(t *testing.T) string {
	t.Helper()
	b := make([]byte, 24)
	_, err := rand.Read(b)
	require.NoError(t, err)
	return hex.EncodeToString(b)
}

// writeTokenFile writes token, padded with whitespace as CI runners and the
// kubelet may write it, to a new file and returns its path.
func writeTokenFile(t *testing.T, path, token string) string {
	t.Helper()
	if path == "" {
		path = filepath.Join(t.TempDir(), "token")
	}
	require.NoError(t, os.WriteFile(path, []byte(token+"\n"), 0o600))
	return path
}

type scriptedAnswer struct {
	status int
	body   string
}

// scriptedServer answers each command with the next answer of its script
// (the last one repeats) and records every request body.
type scriptedServer struct {
	mu       sync.Mutex
	script   map[string][]scriptedAnswer
	requests map[string][]map[string]any
}

func (s *scriptedServer) bodies(cmd string) []map[string]any {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.requests[cmd]
}

func newScriptedServer(t *testing.T, script map[string][]scriptedAnswer) (*scriptedServer, *Client) {
	t.Helper()
	ss := &scriptedServer{script: script, requests: map[string][]map[string]any{}}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ss.mu.Lock()
		defer ss.mu.Unlock()
		cmd := r.URL.Path[1:]
		body, _ := io.ReadAll(r.Body)
		var req map[string]any
		_ = json.Unmarshal(body, &req)
		ss.requests[cmd] = append(ss.requests[cmd], req)
		list := ss.script[cmd]
		if len(list) == 0 {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		a := list[0]
		if len(list) > 1 {
			ss.script[cmd] = list[1:]
		}
		w.WriteHeader(a.status)
		_, _ = w.Write([]byte(a.body))
	}))
	t.Cleanup(srv.Close)
	return ss, NewClient(srv.URL, srv.Client())
}

func authOK(token string) scriptedAnswer {
	return scriptedAnswer{http.StatusOK, `{"token":"` + token + `"}`}
}

func TestLoginJWT(t *testing.T) {
	// Synthetic: request shape from the /auth API reference
	// (https://docs.akeyless.io/reference/auth): access-type jwt, the
	// auth method's access-id and the token in jwt.
	jwt := randomToken(t)
	session := randomToken(t)
	ss, c := newScriptedServer(t, map[string][]scriptedAnswer{
		"auth":       {authOK(session)},
		"list-roles": {{http.StatusOK, `{"roles":[]}`}},
	})
	file := writeTokenFile(t, "", jwt)
	require.NoError(t, c.Login(context.Background(), Login{AccessType: AccessTypeJWT, AccessID: "p-1", IdentityTokenFile: file}))
	require.Len(t, ss.bodies("auth"), 1)
	assert.Equal(t, map[string]any{"access-type": "jwt", "access-id": "p-1", "jwt": jwt}, ss.bodies("auth")[0])

	_, err := c.ListRoles(context.Background())
	require.NoError(t, err)
	assert.Equal(t, session, ss.bodies("list-roles")[0]["token"])
}

func TestLoginK8s(t *testing.T) {
	// Synthetic: the service account token is sent base64 encoded with the
	// gateway's auth config name, as akeyless-csi-provider does
	// (internal/config/authentication.go, authWithK8S).
	sa := randomToken(t)
	ss, c := newScriptedServer(t, map[string][]scriptedAnswer{"auth": {authOK(randomToken(t))}})
	file := writeTokenFile(t, "", sa)
	require.NoError(t, c.Login(context.Background(), Login{
		AccessType: AccessTypeK8s, AccessID: "p-1", IdentityTokenFile: file, K8sAuthConfigName: "k8s-conf",
	}))
	assert.Equal(t, map[string]any{
		"access-type":               "k8s",
		"access-id":                 "p-1",
		"k8s-auth-config-name":      "k8s-conf",
		"k8s-service-account-token": base64.StdEncoding.EncodeToString([]byte(sa)),
	}, ss.bodies("auth")[0])
}

func TestLoginEmptyTokenFile(t *testing.T) {
	// Synthetic: an empty file is an error before anything is sent.
	ss, c := newScriptedServer(t, map[string][]scriptedAnswer{"auth": {authOK(randomToken(t))}})
	file := writeTokenFile(t, "", "  ")
	err := c.Login(context.Background(), Login{AccessType: AccessTypeJWT, AccessID: "p-1", IdentityTokenFile: file})
	require.ErrorContains(t, err, "empty")
	assert.Empty(t, ss.bodies("auth"))
}

func TestReauthenticateOn401RereadsTokenFile(t *testing.T) {
	// Synthetic: the session token is refused once; the client reads the
	// rotated identity token, authenticates again and repeats the call.
	first, second := randomToken(t), randomToken(t)
	s1, s2 := randomToken(t), randomToken(t)
	ss, c := newScriptedServer(t, map[string][]scriptedAnswer{
		"auth":       {authOK(s1), authOK(s2)},
		"list-roles": {{http.StatusUnauthorized, `{"error":"token expired"}`}, {http.StatusOK, `{"roles":[{"role_name":"r"}]}`}},
	})
	file := writeTokenFile(t, "", first)
	require.NoError(t, c.Login(context.Background(), Login{AccessType: AccessTypeJWT, AccessID: "p-1", IdentityTokenFile: file}))
	writeTokenFile(t, file, second)

	roles, err := c.ListRoles(context.Background())
	require.NoError(t, err)
	assert.Len(t, roles, 1)
	auths := ss.bodies("auth")
	require.Len(t, auths, 2)
	assert.Equal(t, first, auths[0]["jwt"])
	assert.Equal(t, second, auths[1]["jwt"], "the token file is read again")
	calls := ss.bodies("list-roles")
	require.Len(t, calls, 2)
	assert.Equal(t, s1, calls[0]["token"])
	assert.Equal(t, s2, calls[1]["token"])
}

func TestReauthenticateOn401OnlyOnce(t *testing.T) {
	// Synthetic: a token refused again after authenticating anew is
	// returned, not retried in a loop.
	ss, c := newScriptedServer(t, map[string][]scriptedAnswer{
		"auth":       {authOK(randomToken(t))},
		"list-roles": {{http.StatusUnauthorized, `{"error":"unauthorized"}`}},
	})
	require.NoError(t, c.Authenticate(context.Background(), "p-1", randomToken(t)))
	_, err := c.ListRoles(context.Background())
	var apiErr *APIError
	require.ErrorAs(t, err, &apiErr)
	assert.Equal(t, http.StatusUnauthorized, apiErr.StatusCode)
	assert.Len(t, ss.bodies("auth"), 2)
	assert.Len(t, ss.bodies("list-roles"), 2)
}

func TestGivenTokenIsNotRenewed(t *testing.T) {
	// Synthetic: a token given with --token has no login to renew it.
	ss, c := newScriptedServer(t, map[string][]scriptedAnswer{
		"auth":       {authOK(randomToken(t))},
		"list-roles": {{http.StatusUnauthorized, `{"error":"unauthorized"}`}},
	})
	c.token = randomToken(t)
	_, err := c.ListRoles(context.Background())
	require.Error(t, err)
	assert.Empty(t, ss.bodies("auth"))
	assert.Len(t, ss.bodies("list-roles"), 1)
}

func TestRefreshBeforeExpiry(t *testing.T) {
	// Synthetic: the auth answer names an expiry; a call made within
	// refreshSkew of it authenticates first.
	now := time.Date(2026, 12, 20, 10, 0, 0, 0, time.UTC)
	s1, s2 := randomToken(t), randomToken(t)
	ss, c := newScriptedServer(t, map[string][]scriptedAnswer{
		"auth": {
			{http.StatusOK, `{"token":"` + s1 + `","expiration":"` + now.Add(time.Hour).Format(time.RFC3339) + `"}`},
			authOK(s2),
		},
		"list-roles": {{http.StatusOK, `{"roles":[]}`}},
	})
	c.now = func() time.Time { return now }
	file := writeTokenFile(t, "", randomToken(t))
	require.NoError(t, c.Login(context.Background(), Login{AccessType: AccessTypeJWT, AccessID: "p-1", IdentityTokenFile: file}))

	_, err := c.ListRoles(context.Background())
	require.NoError(t, err)
	assert.Len(t, ss.bodies("auth"), 1, "an hour left: no refresh")

	now = now.Add(59 * time.Minute)
	_, err = c.ListRoles(context.Background())
	require.NoError(t, err)
	assert.Len(t, ss.bodies("auth"), 2, "a minute left: refreshed")
	assert.Equal(t, s2, ss.bodies("list-roles")[1]["token"])
}

func TestLoginErrorKinds(t *testing.T) {
	file := writeTokenFile(t, "", randomToken(t))
	login := Login{AccessType: AccessTypeJWT, AccessID: "p-1", IdentityTokenFile: file}

	// Synthetic: a rejected identity token (401) is Unauthenticated and a
	// policy refusal (403) Forbidden; the vendor's message is kept.
	for status, kind := range map[int]error{
		http.StatusUnauthorized: llx.ErrUnauthenticated,
		http.StatusForbidden:    llx.ErrForbidden,
	} {
		_, c := newScriptedServer(t, map[string][]scriptedAnswer{"auth": {{status, `{"error":"jwt rejected by auth method"}`}}})
		err := c.Login(context.Background(), login)
		require.ErrorIs(t, err, kind, "status %d", status)
		assert.Contains(t, err.Error(), "jwt rejected by auth method")
	}

	// Synthetic: a transport error is not classified.
	_, c := newScriptedServer(t, nil)
	c.baseURL = "http://127.0.0.1:1"
	err := c.Login(context.Background(), login)
	require.Error(t, err)
	assert.False(t, errors.Is(err, llx.ErrUnauthenticated) || errors.Is(err, llx.ErrForbidden))
}

func TestAuthAnswerExpiresAt(t *testing.T) {
	at := time.Date(2026, 12, 20, 11, 0, 0, 0, time.UTC)
	// Synthetic: the API reference names no format, so each accepted one
	// is covered.
	cases := map[string]struct {
		answer authAnswer
		want   time.Time
	}{
		"none":           {authAnswer{}, time.Time{}},
		"rfc3339":        {authAnswer{Expiration: at.Format(time.RFC3339)}, at},
		"go time string": {authAnswer{Expiration: at.String()}, at},
		"unix seconds":   {authAnswer{Expiration: strconv.FormatInt(at.Unix(), 10)}, at},
		"unparseable":    {authAnswer{Expiration: "soon"}, time.Time{}},
		"creds.expiry s": {authAnswer{Creds: &struct {
			Expiry int64 `json:"expiry"`
		}{at.Unix()}}, at},
		"creds.expiry ms": {authAnswer{Creds: &struct {
			Expiry int64 `json:"expiry"`
		}{at.UnixMilli()}}, at},
	}
	for name, tc := range cases {
		assert.True(t, tc.want.Equal(tc.answer.expiresAt()), "%s: got %v", name, tc.answer.expiresAt())
	}
}
