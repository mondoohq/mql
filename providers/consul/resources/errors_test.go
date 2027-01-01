// Copyright Mondoo, Inc. 2024, 2027
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"

	consulapi "github.com/hashicorp/consul/api"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/llx"
)

// newTestClient points a real Consul client at a test server, so the
// classifiers are exercised against errors the client actually produces rather
// than ones hand-built in the test.
func newTestClient(t *testing.T, status int, body string) *consulapi.Client {
	t.Helper()

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(status)
		_, _ = w.Write([]byte(body))
	}))
	t.Cleanup(srv.Close)

	cfg := consulapi.DefaultConfig()
	cfg.Address = srv.URL
	cfg.Token = ""
	client, err := consulapi.NewClient(cfg)
	require.NoError(t, err)
	return client
}

func TestIsACLSystemDisabled(t *testing.T) {
	t.Run("nil is not a definitive answer", func(t *testing.T) {
		assert.False(t, isACLSystemDisabled(nil))
	})

	// a transport failure must never be read as "the ACL system is off", or a
	// network blip would silently report an empty token inventory and every
	// check written against it would pass
	t.Run("transport error is not a definitive answer", func(t *testing.T) {
		assert.False(t, isACLSystemDisabled(errors.New("dial tcp: connection refused")))
		assert.False(t, isACLSystemDisabled(errors.New("Unexpected response code: 401 (ACL support disabled)")),
			"a plain error carrying the same text must not match")
	})

	t.Run("status and body mapping", func(t *testing.T) {
		tests := []struct {
			name string
			code int
			body string
			want bool
		}{
			// the one answer that may become an empty inventory
			{"acls switched off", http.StatusUnauthorized, aclDisabledMessage, true},
			// an unrecognized token: says nothing about what is behind the
			// endpoint, so it must surface as an error
			{"unknown token", http.StatusForbidden, "ACL not found", false},
			// a token lacking acl:read: reporting "none" would turn a missing
			// permission into a clean audit pass
			{"permission denied", http.StatusForbidden, "Permission denied: token with AccessorID 'x' lacks permission 'acl:read'", false},
			// a 401 from something other than the ACL subsystem must fail
			// loudly rather than read as an absent feature
			{"unrelated 401", http.StatusUnauthorized, "Proxy Authentication Required", false},
			{"server error", http.StatusInternalServerError, "boom", false},
			{"rate limited", http.StatusTooManyRequests, "slow down", false},
			{"not found", http.StatusNotFound, "nope", false},
		}
		for _, tc := range tests {
			t.Run(tc.name, func(t *testing.T) {
				err := consulapi.StatusError{Code: tc.code, Body: tc.body}
				assert.Equal(t, tc.want, isACLSystemDisabled(err))
				// it must also survive being wrapped
				assert.Equal(t, tc.want, isACLSystemDisabled(fmt.Errorf("listing tokens: %w", err)))
			})
		}
	})

	// prove the classifiers match errors a real client produces, not only
	// hand-built ones
	t.Run("matches a real client error", func(t *testing.T) {
		disabled := newTestClient(t, http.StatusUnauthorized, aclDisabledMessage)
		_, _, err := disabled.ACL().TokenList(nil)
		require.Error(t, err)
		assert.True(t, isACLSystemDisabled(err))

		denied := newTestClient(t, http.StatusForbidden, "Permission denied: lacks permission 'acl:read'")
		_, _, err = denied.ACL().TokenList(nil)
		require.Error(t, err)
		assert.False(t, isACLSystemDisabled(err), "permission denied is not an absent feature")
	})
}

func TestIsNotFound(t *testing.T) {
	assert.False(t, isNotFound(nil))
	assert.False(t, isNotFound(errors.New("dial tcp: connection refused")))
	assert.True(t, isNotFound(consulapi.StatusError{Code: http.StatusNotFound, Body: "nope"}))
	assert.True(t, isNotFound(fmt.Errorf("reading policy: %w",
		consulapi.StatusError{Code: http.StatusNotFound})))
	// a permission failure is not an absence
	assert.False(t, isNotFound(consulapi.StatusError{Code: http.StatusForbidden}))
	assert.False(t, isNotFound(consulapi.StatusError{Code: http.StatusUnauthorized}))
}

// routedResponse is one canned answer of a routed test server.
type routedResponse struct {
	status  int
	headers map[string]string
	body    string
}

// newRoutedClient points a real Consul client at a test server answering each
// path with a canned response, so decoding runs through the SDK exactly as it
// does against an agent. An unrouted path answers 404, the status Consul uses
// for an endpoint the build does not serve.
func newRoutedClient(t *testing.T, routes map[string]routedResponse) *consulapi.Client {
	t.Helper()

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		resp, ok := routes[r.URL.Path]
		if !ok {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		// Synthetic: from https://developer.hashicorp.com/consul/api-docs/features/consistency
		// every read endpoint answers with these headers, and the SDK stops
		// parsing the rest of the response metadata when LastContact is absent
		w.Header().Set("X-Consul-Index", "42")
		w.Header().Set("X-Consul-KnownLeader", "true")
		w.Header().Set("X-Consul-LastContact", "0")
		for k, v := range resp.headers {
			w.Header().Set(k, v)
		}
		status := resp.status
		if status == 0 {
			status = http.StatusOK
		}
		w.WriteHeader(status)
		_, _ = w.Write([]byte(resp.body))
	}))
	t.Cleanup(srv.Close)

	cfg := consulapi.DefaultConfig()
	cfg.Address = srv.URL
	cfg.Token = ""
	client, err := consulapi.NewClient(cfg)
	require.NoError(t, err)
	return client
}

func TestClassifyError(t *testing.T) {
	assert.NoError(t, classifyError(nil, "acl:read"))

	// a transport failure carries no claim about the target
	transport := errors.New("dial tcp: connection refused")
	assert.Equal(t, transport, classifyError(transport, "acl:read"))
	assert.Equal(t, llx.ErrorKind_ERROR_KIND_UNSPECIFIED, llx.KindOf(classifyError(transport, "acl:read")))

	tests := []struct {
		name string
		code int
		body string
		want llx.ErrorKind
	}{
		// Synthetic: from https://developer.hashicorp.com/consul/docs/security/acl/troubleshoot
		// (an unknown token answers 403 "ACL not found")
		{"unknown token", http.StatusForbidden, "ACL not found", llx.ErrorKind_ERROR_KIND_UNAUTHENTICATED},
		{"missing grant", http.StatusForbidden, "Permission denied: token with AccessorID 'x' lacks permission 'acl:read'", llx.ErrorKind_ERROR_KIND_FORBIDDEN},
		{"unauthorized", http.StatusUnauthorized, "Unauthorized", llx.ErrorKind_ERROR_KIND_UNAUTHENTICATED},
		{"rate limited", http.StatusTooManyRequests, "rate limit exceeded", llx.ErrorKind_ERROR_KIND_TOO_MANY_REQUESTS},
		{"no leader", http.StatusInternalServerError, "No cluster leader", llx.ErrorKind_ERROR_KIND_UNAVAILABLE},
		{"server error", http.StatusInternalServerError, "rpc error: EOF", llx.ErrorKind_ERROR_KIND_UNSPECIFIED},
		// a 404 is decided by each call site: an absent entry or an absent
		// endpoint, never a refusal
		{"not found", http.StatusNotFound, "", llx.ErrorKind_ERROR_KIND_UNSPECIFIED},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			client := newTestClient(t, tc.code, tc.body)
			_, _, err := client.ACL().TokenList(nil)
			require.Error(t, err)
			classified := classifyError(err, "acl:read")
			assert.Equal(t, tc.want, llx.KindOf(classified))
		})
	}

	t.Run("forbidden names the grant", func(t *testing.T) {
		client := newTestClient(t, http.StatusForbidden, "Permission denied")
		_, _, err := client.ACL().TokenList(nil)
		var lerr *llx.Error
		require.ErrorAs(t, classifyError(err, "acl:read"), &lerr)
		assert.Equal(t, []string{"acl:read"}, lerr.Permissions)
	})
}

func TestErrResultsFiltered(t *testing.T) {
	assert.NoError(t, errResultsFiltered(nil, "nodes", "node:read"))

	// Synthetic: from https://developer.hashicorp.com/consul/api-docs/api-structure#results-filtered-by-acls
	// Consul shortens a list the token may only partly read and flags it in
	// this header, with a 200 status
	nodes := `[{"ID":"40e4a748-2192-161a-0510-9bf59fe950b5","Node":"foo","Address":"10.1.10.12","Datacenter":"dc1"}]`
	filtered := newRoutedClient(t, map[string]routedResponse{
		"/v1/catalog/nodes": {headers: map[string]string{"X-Consul-Results-Filtered-By-ACLs": "true"}, body: nodes},
	})
	list, meta, err := filtered.Catalog().Nodes(nil)
	require.NoError(t, err)
	require.Len(t, list, 1)
	ferr := errResultsFiltered(meta, "catalog nodes", "node:read")
	require.Error(t, ferr)
	assert.Equal(t, llx.ErrorKind_ERROR_KIND_FORBIDDEN, llx.KindOf(ferr))

	complete := newRoutedClient(t, map[string]routedResponse{"/v1/catalog/nodes": {body: nodes}})
	_, meta, err = complete.Catalog().Nodes(nil)
	require.NoError(t, err)
	assert.NoError(t, errResultsFiltered(meta, "catalog nodes", "node:read"))
}
