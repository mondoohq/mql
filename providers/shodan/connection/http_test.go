// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package connection

import (
	"context"
	"errors"
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/shadowscatcher/shodan"
	"github.com/shadowscatcher/shodan/search"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/llx"
)

type roundTripper func(*http.Request) (*http.Response, error)

func (f roundTripper) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func testClient(t *testing.T, rt roundTripper) *shodan.Client {
	client, err := shodan.GetClient("SECRETKEY", NewHTTPClient(rt), false)
	require.NoError(t, err)
	return client
}

// Synthetic: the error bodies follow the {"error": "..."} shape of the Shodan
// API documentation.
func TestAPIError(t *testing.T) {
	t.Run("transport error does not carry the API key", func(t *testing.T) {
		cause := errors.New("connection refused")
		client := testClient(t, func(*http.Request) (*http.Response, error) { return nil, cause })
		ctx, status := WithStatus(context.Background())
		_, err := client.Host(ctx, search.HostParams{IP: "203.0.113.7"})
		require.ErrorContains(t, err, "SECRETKEY", "the client library stopped adding the key, APIError is no longer needed")

		err = APIError(*status, err)
		assert.NotContains(t, err.Error(), "SECRETKEY")
		assert.ErrorContains(t, err, "/shodan/host/203.0.113.7")
		assert.ErrorIs(t, err, cause)
		assert.NotErrorIs(t, err, llx.ErrForbidden)
		assert.False(t, IsRefused(*status))
	})

	t.Run("403 is a refusal", func(t *testing.T) {
		client := testClient(t, func(*http.Request) (*http.Response, error) {
			return &http.Response{StatusCode: 403, Body: io.NopCloser(strings.NewReader(`{"error": "Access denied"}`))}, nil
		})
		ctx, status := WithStatus(context.Background())
		_, err := client.ApiInfo(ctx)
		err = APIError(*status, err)
		assert.ErrorIs(t, err, llx.ErrForbidden)
		assert.ErrorContains(t, err, "Access denied")
	})

	assert.NoError(t, APIError(200, nil))
}

func TestIsRefused(t *testing.T) {
	for status, want := range map[int]bool{
		0: false, 200: false, 401: false, 402: true, 403: true, 404: false, 408: false, 429: false, 500: false, 503: false,
	} {
		assert.Equal(t, want, IsRefused(status), "status %d", status)
	}
}
