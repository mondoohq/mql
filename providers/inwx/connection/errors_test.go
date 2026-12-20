// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package connection

import (
	"context"
	"fmt"
	"net/url"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/llx"
)

// The result codes are the ones of https://account.inwx.de/en/help/apidoc/f/ch04.html.
// Synthetic, except where a case says Measured: no target returned these errors.
func TestClassifyError(t *testing.T) {
	cases := []struct {
		name string
		err  error
		kind llx.ErrorKind
	}{
		{"2200 authentication error", &RPCError{Method: "domain.list", Code: 2200, Msg: "Authentication error"}, llx.ErrorKind_ERROR_KIND_UNAUTHENTICATED},
		{"2501 authentication error, closing", &RPCError{Method: "domain.list", Code: 2501}, llx.ErrorKind_ERROR_KIND_UNAUTHENTICATED},
		{"2201 authorization error", &RPCError{Method: "account.list", Code: 2201, Msg: "Authorization error"}, llx.ErrorKind_ERROR_KIND_FORBIDDEN},
		{"2303 object does not exist", &RPCError{Method: "nameserver.info", Code: 2303}, llx.ErrorKind_ERROR_KIND_NOT_FOUND},
		{"2502 session limit exceeded", &RPCError{Method: "account.login", Code: 2502}, llx.ErrorKind_ERROR_KIND_TOO_MANY_REQUESTS},
		{"2500 command failed, closing", &RPCError{Method: "domain.list", Code: 2500}, llx.ErrorKind_ERROR_KIND_UNAVAILABLE},
		{"2400 command failed stays unclassified", &RPCError{Method: "domain.list", Code: 2400}, llx.ErrorKind_ERROR_KIND_UNSPECIFIED},
		// Measured: api.ote.domrobot.com/jsonrpc/, 2026-12-20, account.info
		// and domain.list without a session answer {"code":2002,"msg":"Command use error"}.
		// 2002 also covers other misuse, so it stays unclassified.
		{"2002 command use error stays unclassified", &RPCError{Method: "account.info", Code: 2002, Msg: "Command use error"}, llx.ErrorKind_ERROR_KIND_UNSPECIFIED},
		{"2005 parameter syntax stays unclassified", &RPCError{Method: "domain.list", Code: 2005}, llx.ErrorKind_ERROR_KIND_UNSPECIFIED},
		{"HTTP 401", &HTTPError{Status: 401, Method: "domain.list"}, llx.ErrorKind_ERROR_KIND_UNAUTHENTICATED},
		{"HTTP 403", &HTTPError{Status: 403, Method: "domain.list"}, llx.ErrorKind_ERROR_KIND_FORBIDDEN},
		{"HTTP 429", &HTTPError{Status: 429, Method: "domain.list"}, llx.ErrorKind_ERROR_KIND_TOO_MANY_REQUESTS},
		{"HTTP 503", &HTTPError{Status: 503, Method: "domain.list"}, llx.ErrorKind_ERROR_KIND_UNAVAILABLE},
		{"HTTP 404 stays unclassified", &HTTPError{Status: 404, Method: "domain.list"}, llx.ErrorKind_ERROR_KIND_UNSPECIFIED},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.kind, llx.KindOf(ClassifyError(tc.err)))
		})
	}
}

func TestUnauthenticatedCoversTheAsset(t *testing.T) {
	err := ClassifyError(&RPCError{Method: "domain.list", Code: 2200})
	var e *llx.Error
	require.ErrorAs(t, err, &e)
	assert.Equal(t, llx.ErrorScope_ERROR_SCOPE_ASSET, e.Scope)

	err = ClassifyError(&RPCError{Method: "account.list", Code: 2201})
	require.ErrorAs(t, err, &e)
	assert.NotEqual(t, llx.ErrorScope_ERROR_SCOPE_ASSET, e.Scope, "a refused method says nothing about the other methods")
}

func TestClassifyErrorLeavesTransportErrorsAlone(t *testing.T) {
	err := &url.Error{Op: "Post", URL: ProductionBaseURL, Err: context.DeadlineExceeded}
	assert.Same(t, error(err), ClassifyError(err))
	assert.Nil(t, ClassifyError(nil))
}

func TestIsObjectNotFound(t *testing.T) {
	assert.True(t, IsObjectNotFound(&RPCError{Code: 2303}))
	assert.True(t, IsObjectNotFound(fmt.Errorf("wrapped: %w", ClassifyError(&RPCError{Code: 2303}))))
	assert.False(t, IsObjectNotFound(&RPCError{Code: 2201}))
	assert.False(t, IsObjectNotFound(&HTTPError{Status: 404}))
}

func TestIsAuthorizationError(t *testing.T) {
	assert.True(t, IsAuthorizationError(ClassifyError(&RPCError{Code: 2201})))
	assert.False(t, IsAuthorizationError(&RPCError{Code: 2200}))
}

func TestRPCErrorMessage(t *testing.T) {
	err := &RPCError{Method: "domain.info", Code: 2003, Msg: "Required parameter missing", Reason: "The following parameter is missing: id"}
	assert.Equal(t, "inwx domain.info failed with code 2003: Required parameter missing (The following parameter is missing: id)", err.Error())
}
