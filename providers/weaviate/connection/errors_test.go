// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package connection

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/weaviate/weaviate-go-client/v6"
)

// statusServer answers the metadata read the Go client makes while it is built,
// and every other request with status and body.
func statusServer(t *testing.T, status int, body string) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1/meta" {
			_, _ = w.Write([]byte(`{"version":"1.38.0"}`))
			return
		}
		w.WriteHeader(status)
		_, _ = w.Write([]byte(body))
	}))
	t.Cleanup(srv.Close)
	return srv
}

// Synthetic: refusals as the server answers them; no live server was checked.
// A request through the Go client and a request the provider makes itself
// report the same status as the same error type.
func TestAPIErrorFromBothPaths(t *testing.T) {
	const body = `{"error":[{"message":"forbidden"}]}`
	paths := map[string]func(*WeaviateConnection) error{
		"go client/nodes": func(c *WeaviateConnection) error {
			_, err := c.Nodes(t.Context())
			return err
		},
		"go client/users": func(c *WeaviateConnection) error {
			_, err := c.DBUsers(t.Context())
			return err
		},
		"rest/schema": func(c *WeaviateConnection) error {
			_, err := c.Schema(t.Context())
			return err
		},
		"rest/groups": func(c *WeaviateConnection) error {
			_, err := c.KnownGroups(t.Context(), "oidc")
			return err
		},
	}
	for name, read := range paths {
		for _, status := range []int{http.StatusUnauthorized, http.StatusForbidden, http.StatusNotFound} {
			t.Run(name+"/"+strconv.Itoa(status), func(t *testing.T) {
				c := testServerConnection(t, statusServer(t, status, body), "")
				err := read(c)
				require.Error(t, err)
				ae, ok := errors.AsType[*APIError](err)
				require.True(t, ok, "want *APIError, got %T: %v", err, err)
				assert.Equal(t, status, ae.StatusCode)
				assert.Equal(t, body, ae.Body)
			})
		}
	}
}

// The Go client's own error stays reachable behind the provider's type, so
// nothing it reports is lost.
func TestClientErrorWrapsGoClientError(t *testing.T) {
	c := testServerConnection(t, statusServer(t, http.StatusForbidden, "no"), "")
	_, err := c.Aliases(t.Context())
	_, ok := errors.AsType[*weaviate.HTTPError](err)
	assert.True(t, ok, "want the Go client's *weaviate.HTTPError behind %T", err)
	assert.Equal(t, "status code: 403, error: no", err.Error())
}

func TestClientErrorKeepsOtherErrors(t *testing.T) {
	assert.NoError(t, clientError(nil))
	plain := context.DeadlineExceeded
	assert.Equal(t, plain, clientError(plain))
}

// Synthetic: a refused connection never gets a status, so it is not an
// APIError; no live server was checked.
func TestRESTTransportFailureIsNotAPIError(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	port := l.Addr().(*net.TCPAddr).Port
	require.NoError(t, l.Close())

	c := &WeaviateConnection{scheme: "http", host: "127.0.0.1", port: port}
	_, err = c.Schema(t.Context())
	require.Error(t, err)
	_, ok := errors.AsType[*APIError](err)
	assert.False(t, ok)
}
