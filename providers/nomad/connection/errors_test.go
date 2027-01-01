// Copyright Mondoo, Inc. 2024, 2027
// SPDX-License-Identifier: BUSL-1.1

package connection

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/hashicorp/nomad/api"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/llx"
)

// apiError makes the SDK answer one request with the given status and body,
// the way Nomad's HTTP server writes an error (command/agent/http.go).
func apiError(t *testing.T, status int, body string) error {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(status)
		_, _ = w.Write([]byte(body))
	}))
	defer srv.Close()
	client, err := api.NewClient(&api.Config{Address: srv.URL})
	require.NoError(t, err)
	_, _, err = client.ACLPolicies().List(nil)
	require.Error(t, err)
	return err
}

func TestClassify(t *testing.T) {
	cases := []struct {
		name   string
		status int
		body   string
		want   error
	}{
		// Synthetic: the messages are those of nomad/structs/errors.go,
		// nomad/acl_endpoint.go and command/agent/http.go.
		{"unknown token", 403, "ACL token not found", llx.ErrUnauthenticated},
		{"missing capability", 403, "Permission denied", llx.ErrForbidden},
		{"acl disabled", 400, "ACL support disabled", llx.ErrNotApplicable},
		{"enterprise only", 501, "Nomad Enterprise only endpoint", llx.ErrNotApplicable},
		{"rate limited", 429, "rate limit exceeded", llx.ErrTooManyRequests},
		{"no leader", 500, "No cluster leader", llx.ErrTargetUnavailable},
		{"unavailable", 503, "", llx.ErrTargetUnavailable},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := Classify(apiError(t, tc.status, tc.body))
			assert.True(t, errors.Is(err, tc.want), "got %v", err)
		})
	}
}

// Synthetic: a 400 that is not about ACLs stays unclassified.
func TestClassifyOtherBadRequest(t *testing.T) {
	err := Classify(apiError(t, 400, "invalid region"))
	assert.Equal(t, llx.ErrorKind_ERROR_KIND_UNSPECIFIED, llx.KindOf(err))
	assert.False(t, IsACLDisabled(err))
}

// Synthetic: a transport error carries no status and stays unclassified,
// so a refused connection is never reported as a forbidden call.
func TestClassifyTransportError(t *testing.T) {
	srv := httptest.NewServer(http.NotFoundHandler())
	addr := srv.URL
	srv.Close()
	client, err := api.NewClient(&api.Config{Address: addr})
	require.NoError(t, err)
	_, _, err = client.ACLPolicies().List(nil)
	require.Error(t, err)
	got := Classify(err)
	assert.False(t, errors.Is(got, llx.ErrForbidden))
	assert.False(t, errors.Is(got, llx.ErrUnauthenticated))
	assert.Equal(t, err, got)
	assert.Nil(t, Classify(nil))
}

func TestIsEnterpriseOnly(t *testing.T) {
	assert.True(t, IsEnterpriseOnly(apiError(t, 501, "Nomad Enterprise only endpoint")))
	assert.False(t, IsEnterpriseOnly(apiError(t, 501, "not implemented")))
	assert.True(t, IsNotFound(apiError(t, 404, "ACL policy not found")))
}

// Synthetic: a 500 for any other reason gives the user nothing to act on.
func TestClassifyServerError(t *testing.T) {
	err := Classify(apiError(t, 500, "rpc error: EOF"))
	assert.Equal(t, llx.ErrorKind_ERROR_KIND_UNSPECIFIED, llx.KindOf(err))
}
