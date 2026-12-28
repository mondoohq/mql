// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package connection

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	duoapi "github.com/duosecurity/duo_api_golang"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/llx"
)

const (
	testIkey = "DIXXXXXXXXXXXXXXXXXX"
	testSkey = "test-secret-key-never-sent"
)

func testClient(t *testing.T, handler http.HandlerFunc) *Client {
	t.Helper()
	srv := httptest.NewTLSServer(handler)
	t.Cleanup(srv.Close)
	host := strings.TrimPrefix(srv.URL, "https://")
	c := NewClient(testIkey, testSkey, host, srv.Client())
	c.sleep = func(time.Duration) {}
	return c
}

func writeJSON(w http.ResponseWriter, status int, body any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(body)
}

// Synthetic: from https://duo.com/docs/adminapi#authentication (requests
// carry a Date header and HTTP Basic auth of the integration key and an HMAC
// signature). The secret key itself never leaves the client.
func TestClientSignsRequests(t *testing.T) {
	var gotAuth, gotDate string
	c := testClient(t, func(w http.ResponseWriter, r *http.Request) {
		gotAuth = r.Header.Get("Authorization")
		gotDate = r.Header.Get("Date")
		for _, vals := range r.Header {
			for _, v := range vals {
				assert.NotContains(t, v, testSkey)
			}
		}
		assert.NotContains(t, r.URL.RawQuery, testSkey)
		writeJSON(w, 200, map[string]any{"stat": "OK", "response": map[string]any{}})
	})

	_, _, err := c.Get("/admin/v1/settings", nil, PermSettings)
	require.NoError(t, err)

	require.True(t, strings.HasPrefix(gotAuth, "Basic "))
	decoded, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(gotAuth, "Basic "))
	require.NoError(t, err)
	user, sig, ok := strings.Cut(string(decoded), ":")
	require.True(t, ok)
	assert.Equal(t, testIkey, user)
	// An HMAC-SHA512 signature, hex encoded.
	assert.Len(t, sig, 128)
	_, err = time.Parse(time.RFC1123Z, gotDate)
	assert.NoError(t, err)
}

// Synthetic: from https://duo.com/docs/adminapi#response-paging (metadata
// carries next_offset until the last page, which has none).
func TestListOffsetWalksAllPages(t *testing.T) {
	var mu sync.Mutex
	var offsets []string
	c := testClient(t, func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		offsets = append(offsets, r.URL.Query().Get("offset"))
		mu.Unlock()
		assert.Equal(t, "2", r.URL.Query().Get("limit"))
		offset, _ := strconv.Atoi(r.URL.Query().Get("offset"))
		switch offset {
		case 0:
			writeJSON(w, 200, map[string]any{"stat": "OK", "response": []string{"a", "b"},
				"metadata": map[string]any{"next_offset": 2, "total_objects": 5}})
		case 2:
			// Some endpoints write the offset as a string.
			writeJSON(w, 200, map[string]any{"stat": "OK", "response": []string{"c", "d"},
				"metadata": map[string]any{"next_offset": "4", "prev_offset": 0, "total_objects": 5}})
		default:
			writeJSON(w, 200, map[string]any{"stat": "OK", "response": []string{"e"},
				"metadata": map[string]any{"prev_offset": 2, "total_objects": 5}})
		}
	})

	var got []string
	err := c.ListOffset("/admin/v1/users", nil, 2, PermReadResource, func(raw json.RawMessage) error {
		var page []string
		if err := json.Unmarshal(raw, &page); err != nil {
			return err
		}
		got = append(got, page...)
		return nil
	})
	require.NoError(t, err)
	assert.Equal(t, []string{"a", "b", "c", "d", "e"}, got)
	assert.Equal(t, []string{"0", "2", "4"}, offsets)
}

// Synthetic: a list answer without metadata is a single page.
func TestListOffsetSinglePageWithoutMetadata(t *testing.T) {
	calls := 0
	c := testClient(t, func(w http.ResponseWriter, r *http.Request) {
		calls++
		writeJSON(w, 200, map[string]any{"stat": "OK", "response": []string{"a"}})
	})
	err := c.ListOffset("/admin/v1/groups", nil, 100, PermReadResource, func(json.RawMessage) error { return nil })
	require.NoError(t, err)
	assert.Equal(t, 1, calls)
}

// Synthetic: a server that keeps answering with the same next_offset must
// not hold the scan forever.
func TestListOffsetStopsOnStuckCursor(t *testing.T) {
	calls := 0
	c := testClient(t, func(w http.ResponseWriter, r *http.Request) {
		calls++
		writeJSON(w, 200, map[string]any{"stat": "OK", "response": []string{},
			"metadata": map[string]any{"next_offset": 0}})
	})
	err := c.ListOffset("/admin/v1/phones", nil, 100, PermReadResource, func(json.RawMessage) error { return nil })
	require.Error(t, err)
	assert.Contains(t, err.Error(), "next_offset")
	assert.Equal(t, 1, calls)
}

// Synthetic: from https://duo.com/docs/adminapi#response-format (failures
// carry stat FAIL, code, message and message_detail).
func TestGetClassifiesRefusals(t *testing.T) {
	tests := []struct {
		name   string
		status int
		code   int
		kind   error
		perms  []string
		scope  llx.ErrorScope
	}{
		{name: "bad signature", status: 401, code: 40103, kind: llx.ErrUnauthenticated, scope: llx.ErrorScope_ERROR_SCOPE_ASSET},
		{name: "missing grant", status: 403, code: 40301, kind: llx.ErrForbidden, perms: []string{PermSettings}},
		{name: "not found", status: 404, code: 40401, kind: llx.ErrNotFound},
		{name: "server error", status: 503, code: 50301, kind: llx.ErrTargetUnavailable},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			c := testClient(t, func(w http.ResponseWriter, r *http.Request) {
				writeJSON(w, tc.status, map[string]any{"stat": "FAIL", "code": tc.code, "message": "refused", "message_detail": "detail"})
			})
			_, _, err := c.Get("/admin/v1/settings", nil, PermSettings)
			require.Error(t, err)
			require.ErrorIs(t, err, tc.kind)
			var classified *llx.Error
			require.True(t, errors.As(err, &classified))
			assert.Equal(t, tc.perms, nilIfEmpty(classified.Permissions))
			assert.Equal(t, tc.scope, classified.Scope)
			assert.Contains(t, err.Error(), strconv.Itoa(tc.code))
			assert.Contains(t, err.Error(), "refused: detail")
		})
	}
}

func nilIfEmpty(s []string) []string {
	if len(s) == 0 {
		return nil
	}
	return s
}

// Synthetic: a 400 (bad parameters) is not a refusal and stays unclassified.
func TestGetLeavesBadRequestUnclassified(t *testing.T) {
	c := testClient(t, func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, 400, map[string]any{"stat": "FAIL", "code": 40002, "message": "Invalid request parameters", "message_detail": "limit"})
	})
	_, _, err := c.Get("/admin/v1/users", nil, PermReadResource)
	require.Error(t, err)
	assert.Equal(t, llx.ErrorKind_ERROR_KIND_UNSPECIFIED, llx.KindOf(err))
	var apiErr *APIError
	require.True(t, errors.As(err, &apiErr))
	assert.Equal(t, 40002, apiErr.Code)
}

// Synthetic: a success status with a body that is not the Admin API's JSON.
func TestGetMalformedBody(t *testing.T) {
	c := testClient(t, func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(200)
		_, _ = w.Write([]byte("<html>not json</html>"))
	})
	_, _, err := c.Get("/admin/v1/users", nil, PermReadResource)
	require.Error(t, err)
	assert.ErrorIs(t, err, llx.ErrMalformedData)
}

// Synthetic: a success status whose envelope says FAIL is not a success.
func TestGetStatFailOnSuccessStatus(t *testing.T) {
	c := testClient(t, func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, 200, map[string]any{"stat": "FAIL", "code": 40002, "message": "Invalid request parameters"})
	})
	_, _, err := c.Get("/admin/v1/users", nil, PermReadResource)
	require.Error(t, err)
	var apiErr *APIError
	require.True(t, errors.As(err, &apiErr))
	assert.Equal(t, 40002, apiErr.Code)
}

// Synthetic: from https://duo.com/docs/adminapi#response-format (429 with
// code 42901 once the rate limit is spent). The SDK retries a 429 with
// backoff before handing it back, so classify is exercised directly.
func TestClassifyRateLimit(t *testing.T) {
	header := http.Header{}
	header.Set("Retry-After", "30")
	err := classify(&APIError{StatusCode: 429, Code: 42901, Endpoint: "/admin/v2/logs/authentication"}, header, PermReadLog)
	require.ErrorIs(t, err, llx.ErrTooManyRequests)
	var classified *llx.Error
	require.True(t, errors.As(err, &classified))
	assert.Equal(t, 30*time.Second, classified.RetryAfter)

	err = classify(&APIError{StatusCode: 429}, http.Header{}, PermReadLog)
	require.ErrorIs(t, err, llx.ErrTooManyRequests)
}

// Synthetic: a 503 from a gateway is retried and the next answer is used.
func TestGetRetriesGatewayError(t *testing.T) {
	var calls int
	var mu sync.Mutex
	c := testClient(t, func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		calls++
		n := calls
		mu.Unlock()
		if n == 1 {
			writeJSON(w, 503, map[string]any{"stat": "FAIL", "code": 50301, "message": "unavailable"})
			return
		}
		writeJSON(w, 200, map[string]any{"stat": "OK", "response": map[string]any{"a": 1}})
	})
	var waits []time.Duration
	c.sleep = func(d time.Duration) { waits = append(waits, d) }
	raw, _, err := c.Get("/admin/v1/settings", nil, PermSettings)
	require.NoError(t, err)
	assert.JSONEq(t, `{"a":1}`, string(raw))
	assert.Equal(t, 2, calls)
	assert.Equal(t, []time.Duration{gatewayBackoff}, waits)
}

// Synthetic: a gateway error that persists is retried twice, with growing
// waits, and then returned unclassified.
func TestGetGivesUpOnGatewayError(t *testing.T) {
	var calls int
	var mu sync.Mutex
	c := testClient(t, func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		calls++
		mu.Unlock()
		writeJSON(w, 502, map[string]any{"stat": "FAIL", "message": "bad gateway"})
	})
	var waits []time.Duration
	c.sleep = func(d time.Duration) { waits = append(waits, d) }
	_, _, err := c.Get("/admin/v1/settings", nil, PermSettings)
	require.Error(t, err)
	assert.Equal(t, llx.ErrorKind_ERROR_KIND_UNSPECIFIED, llx.KindOf(err))
	assert.Equal(t, 1+gatewayRetries, calls)
	assert.Equal(t, []time.Duration{gatewayBackoff, 2 * gatewayBackoff}, waits)
}

// Synthetic: a 500 is not a gateway error and is not retried.
func TestGetDoesNotRetryServerError(t *testing.T) {
	var calls int
	var mu sync.Mutex
	c := testClient(t, func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		calls++
		mu.Unlock()
		writeJSON(w, 500, map[string]any{"stat": "FAIL", "message": "boom"})
	})
	_, _, err := c.Get("/admin/v1/settings", nil, PermSettings)
	require.Error(t, err)
	assert.Equal(t, llx.ErrorKind_ERROR_KIND_UNSPECIFIED, llx.KindOf(err))
	assert.Equal(t, 1, calls)
}

// nilCaller answers every call with neither a response nor an error.
type nilCaller struct{}

func (nilCaller) JSONSignedCall(string, string, duoapi.JSONParams, ...duoapi.DuoApiOption) (*http.Response, []byte, error) {
	return nil, nil, nil
}

// Synthetic: a caller that returns no response and no error is reported as
// an error instead of panicking; no target showed this.
func TestGetNilResponse(t *testing.T) {
	c := &Client{api: nilCaller{}, sleep: func(time.Duration) {}}
	raw, meta, err := c.Get("/admin/v1/settings", nil, PermSettings)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "no response")
	assert.Nil(t, raw)
	assert.Nil(t, meta)
}
