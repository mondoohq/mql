// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package connection

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/cockroachdb/errors"
	"github.com/jomei/notionapi"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestIsUnauthorized(t *testing.T) {
	tests := []struct {
		name string
		err  error
		want bool
	}{
		{
			name: "notion 401",
			err:  &notionapi.Error{Status: http.StatusUnauthorized, Code: "unauthorized"},
			want: true,
		},
		{
			// The reason this uses errors.As rather than a type assertion: a
			// wrapped 401 must still produce the actionable message.
			name: "wrapped notion 401",
			err:  fmt.Errorf("verifying credentials: %w", &notionapi.Error{Status: http.StatusUnauthorized, Code: "unauthorized"}),
			want: true,
		},
		{
			name: "doubly wrapped notion 401",
			err:  errors.Wrap(fmt.Errorf("transport: %w", &notionapi.Error{Status: http.StatusUnauthorized}), "verifying credentials"),
			want: true,
		},
		{
			name: "notion 403 is a real refusal, not a bad token",
			err:  &notionapi.Error{Status: http.StatusForbidden, Code: "restricted_resource"},
			want: false,
		},
		{
			name: "notion 429 is rate limiting",
			err:  &notionapi.Error{Status: http.StatusTooManyRequests},
			want: false,
		},
		{
			name: "a transport error is not an auth failure",
			err:  errors.New("dial tcp: connection refused"),
			want: false,
		},
		{
			name: "nil",
			err:  nil,
			want: false,
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			assert.Equal(t, test.want, isUnauthorized(test.err))
		})
	}
}

// testConnection points Request at an httptest server.
func testConnection(t *testing.T, handler http.HandlerFunc) *NotionConnection {
	t.Helper()
	srv := httptest.NewServer(handler)
	t.Cleanup(srv.Close)
	return &NotionConnection{token: "ntn_test", httpClient: srv.Client(), baseURL: srv.URL + "/v1"}
}

func TestRequest(t *testing.T) {
	t.Run("sends the token, the pinned version and the body", func(t *testing.T) {
		conn := testConnection(t, func(w http.ResponseWriter, r *http.Request) {
			assert.Equal(t, http.MethodPost, r.Method)
			assert.Equal(t, "/v1/search", r.URL.Path)
			assert.Equal(t, "Bearer ntn_test", r.Header.Get("Authorization"))
			assert.Equal(t, "2025-09-03", r.Header.Get("Notion-Version"))
			body := map[string]any{}
			assert.NoError(t, json.NewDecoder(r.Body).Decode(&body))
			assert.Equal(t, "data_source", body["value"])
			_, _ = w.Write([]byte(`{"object":"list","has_more":false}`))
		})
		var out struct {
			Object  string `json:"object"`
			HasMore bool   `json:"has_more"`
		}
		require.NoError(t, conn.Request(context.Background(), http.MethodPost, "search", map[string]string{"value": "data_source"}, &out))
		assert.Equal(t, "list", out.Object)
	})

	t.Run("an error body becomes a notionapi.Error", func(t *testing.T) {
		// Synthetic: the error body shape of Notion's Status codes reference.
		conn := testConnection(t, func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusBadRequest)
			_, _ = w.Write([]byte(`{"object":"error","status":400,"code":"validation_error","message":"body.filter.value should be \"page\" or \"data_source\""}`))
		})
		err := conn.Request(context.Background(), http.MethodPost, "search", nil, nil)
		var apiErr *notionapi.Error
		require.ErrorAs(t, err, &apiErr)
		assert.Equal(t, http.StatusBadRequest, apiErr.Status)
		assert.Equal(t, notionapi.ErrorCode("validation_error"), apiErr.Code)
	})

	t.Run("a non-JSON error keeps the status", func(t *testing.T) {
		// Synthetic: a proxy answering with HTML; no live target showed this.
		conn := testConnection(t, func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusBadGateway)
			_, _ = w.Write([]byte(`<html>bad gateway</html>`))
		})
		err := conn.Request(context.Background(), http.MethodGet, "databases/x", nil, nil)
		var apiErr *notionapi.Error
		require.ErrorAs(t, err, &apiErr)
		assert.Equal(t, http.StatusBadGateway, apiErr.Status)
	})

	t.Run("a 429 is retried", func(t *testing.T) {
		// Synthetic: a rate limit that clears after one retry.
		calls := 0
		conn := testConnection(t, func(w http.ResponseWriter, r *http.Request) {
			calls++
			if calls == 1 {
				w.Header().Set("Retry-After", "0")
				w.WriteHeader(http.StatusTooManyRequests)
				_, _ = w.Write([]byte(`{"object":"error","status":429,"code":"rate_limited","message":"slow down"}`))
				return
			}
			_, _ = w.Write([]byte(`{}`))
		})
		require.NoError(t, conn.Request(context.Background(), http.MethodPost, "search", map[string]string{}, &struct{}{}))
		assert.Equal(t, 2, calls)
	})

	t.Run("a persistent 429 stops after the retries", func(t *testing.T) {
		// Synthetic: a rate limit that never clears.
		calls := 0
		conn := testConnection(t, func(w http.ResponseWriter, r *http.Request) {
			calls++
			w.Header().Set("Retry-After", "0")
			w.WriteHeader(http.StatusTooManyRequests)
			_, _ = w.Write([]byte(`{"object":"error","status":429,"code":"rate_limited","message":"slow down"}`))
		})
		err := conn.Request(context.Background(), http.MethodPost, "search", nil, nil)
		var apiErr *notionapi.Error
		require.ErrorAs(t, err, &apiErr)
		assert.Equal(t, http.StatusTooManyRequests, apiErr.Status)
		assert.Equal(t, notionMaxRetries+1, calls)
	})
}
