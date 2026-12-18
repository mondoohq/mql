// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package connection

import (
	"errors"
	"fmt"
	"testing"

	"github.com/ovh/go-ovh/ovh"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/llx"
)

func TestClassify(t *testing.T) {
	var wrapped403 error = &ovh.APIError{Code: 403}
	// Synthetic: go-ovh APIError values as UnmarshalResponse builds them; no
	// target showed this.
	cases := []struct {
		name  string
		err   error
		kind  llx.ErrorKind
		perms []string
	}{
		{"401", &ovh.APIError{Code: 401, Message: "This credential is not valid"}, llx.ErrorKind_ERROR_KIND_UNAUTHENTICATED, nil},
		{"403 with details", &ovh.APIError{Code: 403, Message: "Missing IAM permissions", Details: map[string]string{
			"unauthorizedActionsByIAM": "account:apiovh:iam/policy/get, account:apiovh:me/get"}},
			llx.ErrorKind_ERROR_KIND_FORBIDDEN, []string{"account:apiovh:iam/policy/get", "account:apiovh:me/get"}},
		{"403 without details", &ovh.APIError{Code: 403, Message: "This call has not been granted"}, llx.ErrorKind_ERROR_KIND_FORBIDDEN, []string{"fallback:action"}},
		{"429", &ovh.APIError{Code: 429}, llx.ErrorKind_ERROR_KIND_TOO_MANY_REQUESTS, nil},
		{"503", &ovh.APIError{Code: 503}, llx.ErrorKind_ERROR_KIND_UNAVAILABLE, nil},
		{"wrapped 403", fmt.Errorf("reading: %w", wrapped403), llx.ErrorKind_ERROR_KIND_FORBIDDEN, []string{"fallback:action"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := Classify(tc.err, "fallback:action")
			var lerr *llx.Error
			require.ErrorAs(t, got, &lerr)
			assert.Equal(t, tc.kind, lerr.Kind)
			assert.Equal(t, tc.perms, lerr.Permissions)
		})
	}
}

func TestClassifyLeavesOthersUnclassified(t *testing.T) {
	// Synthetic: 404 and 400 are the caller's to interpret, and a transport
	// failure is not an answer from the API.
	for _, err := range []error{
		&ovh.APIError{Code: 404},
		&ovh.APIError{Code: 400},
		errors.New("dial tcp: connection refused"),
	} {
		got := Classify(err, "x")
		assert.Same(t, err, got)
		assert.Equal(t, llx.ErrorKind_ERROR_KIND_UNSPECIFIED, llx.KindOf(got))
	}
}

func TestStatusHelpers(t *testing.T) {
	assert.True(t, IsNotFound(&ovh.APIError{Code: 404}))
	assert.True(t, IsNotFound(llx.NotFound(&ovh.APIError{Code: 404})))
	assert.True(t, IsForbidden(&ovh.APIError{Code: 403}))
	assert.True(t, IsForbidden(&ovh.APIError{Code: 401}))
	assert.True(t, IsBadRequest(&ovh.APIError{Code: 400}))
	assert.False(t, IsForbidden(errors.New("dial tcp: i/o timeout")))
	assert.False(t, IsNotFound(nil))
	assert.Equal(t, 0, StatusCode(errors.New("boom")))
}

func TestIsTransient(t *testing.T) {
	// Synthetic: which answers a later read may change.
	assert.True(t, IsTransient(errors.New("connection reset")))
	assert.True(t, IsTransient(&ovh.APIError{Code: 429}))
	assert.True(t, IsTransient(&ovh.APIError{Code: 503}))
	assert.False(t, IsTransient(&ovh.APIError{Code: 403}))
	assert.False(t, IsTransient(&ovh.APIError{Code: 404}))
	assert.False(t, IsTransient(nil))
}
