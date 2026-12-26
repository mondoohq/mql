// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package connection

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/llx"
)

func testConn(srv *httptest.Server) *DigicertConnection {
	return &DigicertConnection{apiKey: "test-key", region: "us", baseURL: srv.URL, client: srv.Client()}
}

type item struct {
	ID int `json:"id"`
}

// Measured: certcentral.digicert.eu, Services API v2, 2026-12-24. The error
// bodies are the ones the instance returned for an unknown key and for an
// order that does not exist.
const (
	invalidKeyBody = `{"errors":[{"code":"access_denied|access_denied_invalid_key","message":"Access denied due to access_denied_invalid_key."}]}`
	notFoundBody   = `{"errors": [{"code": "not_found|route", "message": "The specified route was not found."}]}`
)

func TestGetSendsTheKeyHeader(t *testing.T) {
	// Synthetic: a stand-in server that checks the header the client sends;
	// the instance measured accepts the key in X-DC-DEVKEY.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		assert.Equal(t, "test-key", r.Header.Get("X-DC-DEVKEY"))
		assert.Equal(t, "/account", r.URL.Path)
		fmt.Fprint(w, `{"id": 7}`)
	}))
	defer srv.Close()

	var out item
	require.NoError(t, testConn(srv).Get(context.Background(), "/account", nil, &out))
	assert.Equal(t, 7, out.ID)
}

func TestGetPagedFollowsOffsets(t *testing.T) {
	// Synthetic: a list longer than one page; the account measured had one
	// record per list.
	var offsets []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		offsets = append(offsets, r.URL.Query().Get("offset"))
		assert.Equal(t, "1000", r.URL.Query().Get("limit"))
		assert.Equal(t, "true", r.URL.Query().Get("keep"))
		switch r.URL.Query().Get("offset") {
		case "0":
			fmt.Fprint(w, `{"users":[{"id":1},{"id":2}],"page":{"total":3,"limit":2,"offset":0}}`)
		case "2":
			fmt.Fprint(w, `{"users":[{"id":3}],"page":{"total":3,"limit":2,"offset":2}}`)
		default:
			t.Errorf("unexpected offset %q", r.URL.Query().Get("offset"))
		}
	}))
	defer srv.Close()

	got, err := GetPaged[item](context.Background(), testConn(srv), "/user", map[string][]string{"keep": {"true"}}, "users")
	require.NoError(t, err)
	assert.Equal(t, []item{{1}, {2}, {3}}, got)
	assert.Equal(t, []string{"0", "2"}, offsets)
}

func TestGetPagedEmptyListHasNoKey(t *testing.T) {
	// Measured: certcentral.digicert.eu, 2026-12-24. An account without
	// orders answers the order list with the page envelope alone.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, `{"page": {"total": 0, "limit": 1000, "offset": 0}}`)
	}))
	defer srv.Close()

	got, err := GetPaged[item](context.Background(), testConn(srv), "/order/certificate", nil, "orders")
	require.NoError(t, err)
	assert.NotNil(t, got)
	assert.Empty(t, got)
}

func TestGetPagedWithoutPageEnvelope(t *testing.T) {
	// Measured: certcentral.digicert.eu, 2026-12-24. The API key list has no
	// page envelope.
	calls := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		fmt.Fprint(w, `{"api_keys": [{"id": 14140}]}`)
	}))
	defer srv.Close()

	got, err := GetPaged[item](context.Background(), testConn(srv), "/key", nil, "api_keys")
	require.NoError(t, err)
	assert.Equal(t, []item{{14140}}, got)
	assert.Equal(t, 1, calls)
}

func TestGetPagedStopsWhenTheTotalNeverComesTrue(t *testing.T) {
	// Synthetic: a total larger than what the API ever returns; no target
	// showed this.
	calls := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		if r.URL.Query().Get("offset") == "0" {
			fmt.Fprint(w, `{"orders":[{"id":1}],"page":{"total":5,"limit":1000,"offset":0}}`)
			return
		}
		fmt.Fprint(w, `{"page":{"total":5,"limit":1000,"offset":1}}`)
	}))
	defer srv.Close()

	got, err := GetPaged[item](context.Background(), testConn(srv), "/order/certificate", nil, "orders")
	require.NoError(t, err)
	assert.Equal(t, []item{{1}}, got)
	assert.Equal(t, 2, calls)
}

func TestInvalidKeyIsUnauthenticatedForTheAsset(t *testing.T) {
	// Measured: certcentral.digicert.eu, 2026-12-24. Status 403 with
	// invalidKeyBody is what the instance returned for an unknown key.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusForbidden)
		fmt.Fprint(w, invalidKeyBody)
	}))
	defer srv.Close()

	err := testConn(srv).Get(context.Background(), "/account", nil, nil)
	require.Error(t, err)
	assert.True(t, IsInvalidKey(err))
	assert.False(t, IsForbidden(err))

	classified := Classify(fmt.Errorf("wrapped: %w", err))
	assert.ErrorIs(t, classified, llx.ErrUnauthenticated)
	var lerr *llx.Error
	require.ErrorAs(t, classified, &lerr)
	assert.Equal(t, llx.ErrorScope_ERROR_SCOPE_ASSET, lerr.Scope)
}

func TestClassify(t *testing.T) {
	// Synthetic: the statuses below, apart from 404, were not provoked on a
	// live instance. The 429 body is the one DigiCert documents.
	respond := func(status int, body string, header map[string]string) error {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			for k, v := range header {
				w.Header().Set(k, v)
			}
			w.WriteHeader(status)
			fmt.Fprint(w, body)
		}))
		defer srv.Close()
		_, err := GetPaged[item](context.Background(), testConn(srv), "/user", nil, "users")
		return err
	}

	forbidden := respond(http.StatusForbidden, `{"errors":[{"code":"access_denied","message":"no"}]}`, nil)
	assert.True(t, IsForbidden(forbidden))
	assert.False(t, IsInvalidKey(forbidden))
	assert.ErrorIs(t, Classify(forbidden), llx.ErrForbidden)

	limited := respond(http.StatusTooManyRequests,
		`{"errors":[{"code":"request_limit_exceeded","message":"Service unavailable, please limit request volume"}]}`,
		map[string]string{"Retry-After": "30"})
	assert.ErrorIs(t, Classify(limited), llx.ErrTooManyRequests)
	var apiErr *APIError
	require.ErrorAs(t, limited, &apiErr)
	assert.Equal(t, 30*time.Second, apiErr.RetryAfter)
	assert.Equal(t, "request_limit_exceeded", apiErr.Code)

	assert.ErrorIs(t, Classify(respond(http.StatusBadGateway, "<html>bad gateway</html>", nil)), llx.ErrTargetUnavailable)

	// A missing record is not a refusal: it stays unclassified.
	notFound := respond(http.StatusNotFound, notFoundBody, nil)
	assert.True(t, IsNotFound(notFound))
	assert.Equal(t, llx.ErrorKind_ERROR_KIND_UNSPECIFIED, llx.KindOf(Classify(notFound)))
	assert.Contains(t, notFound.Error(), "not_found|route")
}

func TestClassifiersRejectTransportErrors(t *testing.T) {
	// Synthetic: an error that never reached the API; no target showed this.
	err := errors.New("dial tcp: connection refused")
	assert.False(t, IsInvalidKey(err))
	assert.False(t, IsForbidden(err))
	assert.False(t, IsNotFound(err))
	assert.Same(t, err, Classify(err))
}

func TestGetPagedMalformedBody(t *testing.T) {
	// Synthetic: a body that is not JSON; no target showed this.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, `<html>maintenance</html>`)
	}))
	defer srv.Close()

	_, err := GetPaged[item](context.Background(), testConn(srv), "/user", nil, "users")
	assert.ErrorIs(t, err, llx.ErrMalformedData)
}
