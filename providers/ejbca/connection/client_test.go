// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package connection

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/llx"
)

func testConnection(t *testing.T, handler http.HandlerFunc) *EjbcaConnection {
	t.Helper()
	srv := httptest.NewTLSServer(handler)
	t.Cleanup(srv.Close)
	return &EjbcaConnection{apiRoot: srv.URL, host: "test", client: srv.Client()}
}

func answer(status int, contentType string, body string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", contentType)
		w.WriteHeader(status)
		_, _ = w.Write([]byte(body))
	}
}

// The refusals of EJBCA 9.6.3 Community, 2026-12-24, each with the status
// and body the instance sent.
func TestClassify(t *testing.T) {
	cases := []struct {
		name        string
		status      int
		contentType string
		body        string
		kind        error
		assetScope  bool
		// which of IsUnauthenticated, IsForbidden and IsDisabled match
		unauthenticated, forbidden, disabled bool
	}{
		{
			// Measured: a request without a client certificate, and one
			// with a certificate no CA of the instance issued.
			name: "no login", status: 403, contentType: "application/json",
			body: `{"error_code":403,"error_message":"Error no client certificate or OAuth token received for authentication."}`,
			kind: llx.ErrUnauthenticated, assetScope: true, unauthenticated: true,
		},
		{
			// Measured: a certificate of the instance that is in no role.
			name: "no role", status: 403, contentType: "application/json",
			body: `{"error_code":403,"error_message":"Administrator is not authorized to resource /administrator. Msg: ."}`,
			kind: llx.ErrForbidden, forbidden: true,
		},
		{
			// Measured: a REST API switched off in the protocol
			// configuration. The body is HTML.
			name: "switched off", status: 403, contentType: "text/html",
			body: `<html><head><title>Error</title></head><body>This service has been disabled.</body></html>`,
			kind: llx.ErrNotApplicable, disabled: true,
		},
		{
			// Synthetic: no instance showed these.
			name: "rate limit", status: 429, contentType: "application/json",
			body: `{"error_code":429,"error_message":"slow down"}`,
			kind: llx.ErrTooManyRequests,
		},
		{
			name: "server error", status: 503, contentType: "text/html", body: `<html>down</html>`,
			kind: llx.ErrTargetUnavailable,
		},
	}
	for _, c := range cases {
		conn := testConnection(t, answer(c.status, c.contentType, c.body))
		err := conn.Get(context.Background(), "/v1/ca", nil)
		require.Error(t, err, c.name)
		assert.Equal(t, c.unauthenticated, IsUnauthenticated(err), c.name)
		assert.Equal(t, c.forbidden, IsForbidden(err), c.name)
		assert.Equal(t, c.disabled, IsDisabled(err), c.name)
		classified := Classify(err)
		assert.ErrorIs(t, classified, c.kind, c.name)
		var lerr *llx.Error
		require.True(t, errors.As(classified, &lerr), c.name)
		assert.Equal(t, c.assetScope, lerr.Scope == llx.ErrorScope_ERROR_SCOPE_ASSET, c.name)
	}
}

// Measured: an unknown profile name answers 400, which is no refusal.
func TestClassifyLeavesOtherErrors(t *testing.T) {
	conn := testConnection(t, answer(400, "application/json",
		`{"error_code":400,"error_message":"Invalid search criteria, unknown certificate profile."}`))
	err := conn.Get(context.Background(), "/v2/certificate/profile/NOPE", nil)
	require.Error(t, err)
	assert.Same(t, err, Classify(err))
	assert.ErrorContains(t, err, "unknown certificate profile")

	// Synthetic: an error that is no API answer.
	plain := errors.New("connection reset")
	assert.Same(t, plain, Classify(plain))
	assert.False(t, IsForbidden(plain))
	assert.False(t, IsUnauthenticated(plain))
	assert.False(t, IsDisabled(plain))
}

// Synthetic: a body that is not JSON where JSON is expected.
func TestGetMalformedBody(t *testing.T) {
	conn := testConnection(t, answer(200, "application/json", `<html>login</html>`))
	var out map[string]any
	err := conn.Get(context.Background(), "/v1/ca", &out)
	assert.ErrorIs(t, err, llx.ErrMalformedData)
}

type pageRequest struct {
	Pagination struct {
		PageSize    int `json:"page_size"`
		CurrentPage int `json:"current_page"`
	} `json:"pagination"`
	Criteria []map[string]string `json:"criteria"`
}

// pagedServer serves total records, numbered from 0, as the version 2
// search does: pages count from 1, and a page past the end has an empty list
// and no total (measured on EJBCA 9.6.3).
func pagedServer(t *testing.T, total int, pages *[]int) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		assert.Equal(t, http.MethodPost, r.Method)
		var req pageRequest
		require.NoError(t, json.NewDecoder(r.Body).Decode(&req))
		*pages = append(*pages, req.Pagination.CurrentPage)
		assert.Len(t, req.Criteria, 1)
		items := []map[string]int{}
		start := (req.Pagination.CurrentPage - 1) * req.Pagination.PageSize
		for i := start; i < start+req.Pagination.PageSize && i < total; i++ {
			items = append(items, map[string]int{"n": i})
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"certificates":       items,
			"pagination_summary": map[string]int{"page_size": req.Pagination.PageSize, "current_page": req.Pagination.CurrentPage},
		})
	}
}

// Synthetic: walks of several pages, with a small page size.
func TestSearchPaged(t *testing.T) {
	criteria := []map[string]string{{"property": "STATUS", "value": "CERT_ACTIVE", "operation": "EQUAL"}}
	cases := []struct {
		total int
		pages []int
	}{
		{0, []int{1}},
		{1, []int{1}},
		{5, []int{1, 2, 3}},
		// A full last page cannot be told from one with more behind it.
		{4, []int{1, 2, 3}},
	}
	for _, c := range cases {
		var pages []int
		conn := testConnection(t, pagedServer(t, c.total, &pages))
		var got []int
		err := searchPaged(context.Background(), conn, "/v2/certificate/search", criteria, "certificates", 2,
			func(page []struct {
				N int `json:"n"`
			}) {
				for _, item := range page {
					got = append(got, item.N)
				}
			})
		require.NoError(t, err)
		assert.Equal(t, c.pages, pages, "total %d", c.total)
		require.Len(t, got, c.total)
		for i, n := range got {
			assert.Equal(t, i, n)
		}
	}
}

// Synthetic: a refusal on a later page ends the walk with that error.
func TestSearchPagedStopsOnError(t *testing.T) {
	calls := 0
	conn := testConnection(t, func(w http.ResponseWriter, r *http.Request) {
		calls++
		if calls == 2 {
			answer(503, "text/html", "down")(w, r)
			return
		}
		_, _ = w.Write([]byte(`{"certificates":[{"n":1},{"n":2}]}`))
	})
	err := searchPaged(context.Background(), conn, "/v2/certificate/search", nil, "certificates", 2, func(page []map[string]int) {})
	require.Error(t, err)
	assert.ErrorIs(t, Classify(err), llx.ErrTargetUnavailable)
	assert.Equal(t, 2, calls)
}

// Synthetic: a list that is absent or null is an empty page.
func TestSearchPagedWithoutList(t *testing.T) {
	for _, body := range []string{`{}`, `{"certificates":null}`} {
		conn := testConnection(t, answer(200, "application/json", body))
		n := 0
		err := searchPaged(context.Background(), conn, "/x", nil, "certificates", 2, func(page []map[string]int) { n += len(page) })
		require.NoError(t, err, body)
		assert.Zero(t, n, body)
	}
}
