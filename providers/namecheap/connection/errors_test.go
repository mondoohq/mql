// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package connection

import (
	"context"
	"net/url"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/llx"
)

// All cases are Synthetic: the numbers and texts come from the global error
// codes at https://www.namecheap.com/support/api/error-codes/ and the
// per-command tables at https://www.namecheap.com/support/api/methods/; no
// target showed them. 1011102 carries the text the API is reported to send
// for a wrong key.
func TestClassifyError(t *testing.T) {
	cases := []struct {
		name       string
		err        *APIError
		kind       llx.ErrorKind
		assetScope bool
	}{
		{"wrong API key", &APIError{Number: 1011102, Message: "API Key is invalid or API access has not been enabled"}, llx.ErrorKind_ERROR_KIND_UNAUTHENTICATED, true},
		{"missing API user", &APIError{Number: 1010101, Message: "Parameter APIUser is missing"}, llx.ErrorKind_ERROR_KIND_UNAUTHENTICATED, true},
		{"missing API key", &APIError{Number: 1010102, Message: "Parameter APIKey is missing"}, llx.ErrorKind_ERROR_KIND_UNAUTHENTICATED, true},
		{"client ip not whitelisted", &APIError{Number: 1011150, Message: "Parameter RequestIP is invalid"}, llx.ErrorKind_ERROR_KIND_FORBIDDEN, true},
		{"client ip locked", &APIError{Number: 1017150, Message: "Parameter RequestIP is disabled or locked"}, llx.ErrorKind_ERROR_KIND_FORBIDDEN, true},
		{"access denied on a domain", &APIError{Number: 4011103, Message: "Access denied"}, llx.ErrorKind_ERROR_KIND_FORBIDDEN, false},
		{"domain not found", &APIError{Number: 2019166, Message: "Domain not found"}, llx.ErrorKind_ERROR_KIND_NOT_FOUND, false},
		{"unknown exception", &APIError{Number: 5050169, Message: "Unknown exceptions"}, llx.ErrorKind_ERROR_KIND_UNAVAILABLE, false},
		{"registry failure", &APIError{Number: 3050900, Message: "Unknown error from Enom"}, llx.ErrorKind_ERROR_KIND_UNAVAILABLE, false},
		{"unlisted number", &APIError{Number: 2030166, Message: "Domain is invalid"}, llx.ErrorKind_ERROR_KIND_UNSPECIFIED, false},
		{"HTTP 405 rate limit", &APIError{HTTPStatus: 405, Message: "Method Not Allowed"}, llx.ErrorKind_ERROR_KIND_TOO_MANY_REQUESTS, false},
		{"HTTP 500", &APIError{HTTPStatus: 500}, llx.ErrorKind_ERROR_KIND_UNAVAILABLE, false},
		{"HTTP 404", &APIError{HTTPStatus: 404}, llx.ErrorKind_ERROR_KIND_UNSPECIFIED, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			tc.err.Command = "namecheap.domains.getList"
			err := ClassifyError(tc.err)
			assert.Equal(t, tc.kind, llx.KindOf(err))
			var e *llx.Error
			if tc.assetScope {
				require.ErrorAs(t, err, &e)
				assert.Equal(t, llx.ErrorScope_ERROR_SCOPE_ASSET, e.Scope)
			} else if tc.kind != llx.ErrorKind_ERROR_KIND_UNSPECIFIED {
				require.ErrorAs(t, err, &e)
				assert.NotEqual(t, llx.ErrorScope_ERROR_SCOPE_ASSET, e.Scope, "a per-call refusal must not wipe out the asset")
			}
		})
	}
}

func TestClassifyErrorCarriesRetryAfter(t *testing.T) {
	err := ClassifyError(&APIError{Command: "c", HTTPStatus: 405, RetryAfter: 7 * time.Second})
	var e *llx.Error
	require.ErrorAs(t, err, &e)
	assert.Equal(t, 7*time.Second, e.RetryAfter)
}

func TestClassifyErrorWhitelistHint(t *testing.T) {
	err := ClassifyError(&APIError{Command: "c", Number: 1011150, Message: "Invalid request IP: 203.0.113.7"})
	assert.Contains(t, err.Error(), "Invalid request IP: 203.0.113.7")
	assert.Contains(t, err.Error(), "Namecheap API Access")
}

func TestClassifyErrorLeavesTransportErrorsAlone(t *testing.T) {
	err := &url.Error{Op: "Get", URL: "https://api.namecheap.com/xml.response", Err: context.DeadlineExceeded}
	assert.Same(t, error(err), ClassifyError(err))
	assert.Nil(t, ClassifyError(nil))
}
