// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"testing"
	"time"

	"github.com/auth0/go-auth0/v3/management"
	"github.com/auth0/go-auth0/v3/management/core"
	"github.com/stretchr/testify/assert"
	"go.mondoo.com/mql/llx"
)

// apiError builds the error the SDK returns for a non-2xx answer: the typed
// error for the status wrapping a core.APIError that carries the raw body.
func apiError(status int, header http.Header, body string) error {
	base := core.NewAPIError(status, header, errors.New(body))
	switch status {
	case 401:
		return &management.UnauthorizedError{APIError: base}
	case 402:
		return &management.PaymentRequiredError{APIError: base}
	case 403:
		return &management.ForbiddenError{APIError: base}
	case 429:
		return &management.TooManyRequestsError{APIError: base}
	}
	return base
}

func TestClassifyAuth0Error(t *testing.T) {
	// Synthetic: the body shape the Management API sends for a missing scope.
	scope := apiError(403, nil, `{"statusCode":403,"error":"Forbidden","message":"Insufficient scope, expected any of: read:groups","errorCode":"insufficient_scope"}`)
	got := classifyAuth0Error(scope, "read:groups")
	assert.Equal(t, llx.ErrorKind_ERROR_KIND_FORBIDDEN, llx.KindOf(got))
	var e *llx.Error
	assert.True(t, errors.As(got, &e))
	assert.Equal(t, []string{"read:groups"}, e.Permissions)
	assert.True(t, isRefusal(got))

	// Synthetic: a feature not enabled for the tenant is NotApplicable, not Forbidden.
	feature := apiError(403, nil, `{"statusCode":403,"error":"Forbidden","message":"This feature is not enabled for this tenant.","errorCode":"feature_not_enabled"}`)
	got = classifyAuth0Error(feature, "read:groups")
	assert.Equal(t, llx.ErrorKind_ERROR_KIND_NOT_APPLICABLE, llx.KindOf(got))
	assert.True(t, isRefusal(got))

	// Synthetic: a paid plan is required.
	plan := apiError(402, nil, `{"statusCode":402,"error":"Payment Required","message":"A paid subscription is required for this feature."}`)
	assert.Equal(t, llx.ErrorKind_ERROR_KIND_NOT_APPLICABLE, llx.KindOf(classifyAuth0Error(plan, "read:agents")))

	// Synthetic: an expired token.
	auth := apiError(401, nil, `{"statusCode":401,"error":"Unauthorized","message":"Expired token received for JSON Web Token validation"}`)
	got = classifyAuth0Error(auth, "read:clients")
	assert.Equal(t, llx.ErrorKind_ERROR_KIND_UNAUTHENTICATED, llx.KindOf(got))
	assert.False(t, isRefusal(got))

	// Synthetic: rate limited, with the server's wait hint.
	limited := apiError(429, http.Header{"Retry-After": []string{"7"}}, `{"statusCode":429,"error":"Too Many Requests"}`)
	got = classifyAuth0Error(limited, "read:users")
	assert.Equal(t, llx.ErrorKind_ERROR_KIND_TOO_MANY_REQUESTS, llx.KindOf(got))
	assert.True(t, errors.As(got, &e))
	assert.Equal(t, 7*time.Second, e.RetryAfter)

	// Synthetic: a server error.
	assert.Equal(t, llx.ErrorKind_ERROR_KIND_UNAVAILABLE, llx.KindOf(classifyAuth0Error(apiError(503, nil, "unavailable"), "read:users")))

	// Synthetic: a 404 is not a refusal and stays unclassified.
	notFound := apiError(404, nil, `{"statusCode":404,"error":"Not Found","message":"The client does not exist"}`)
	got = classifyAuth0Error(notFound, "read:clients")
	assert.Equal(t, llx.ErrorKind_ERROR_KIND_UNSPECIFIED, llx.KindOf(got))
	assert.Same(t, notFound, got)

	// Synthetic: a transport failure never reached the API and stays unclassified.
	transport := fmt.Errorf("Get \"https://tenant.auth0.com/api/v2/groups\": %w", context.DeadlineExceeded)
	got = classifyAuth0Error(transport, "read:groups")
	assert.Equal(t, llx.ErrorKind_ERROR_KIND_UNSPECIFIED, llx.KindOf(got))
	assert.False(t, isRefusal(got))

	assert.Nil(t, classifyAuth0Error(nil, "read:groups"))
}

func TestRetryAfter(t *testing.T) {
	// Synthetic: header names match case-insensitively.
	assert.Equal(t, 3*time.Second, retryAfter(map[string][]string{"retry-after": {"3"}}))

	// Synthetic: X-RateLimit-Reset is an epoch in the future.
	reset := time.Now().Add(time.Minute).Unix()
	d := retryAfter(map[string][]string{"X-RateLimit-Reset": {fmt.Sprintf("%d", reset)}})
	assert.Greater(t, d, 30*time.Second)
	assert.LessOrEqual(t, d, time.Minute)

	// Synthetic: a reset in the past, or no hint at all, is no wait.
	assert.Equal(t, time.Duration(0), retryAfter(map[string][]string{"X-RateLimit-Reset": {"1"}}))
	assert.Equal(t, time.Duration(0), retryAfter(nil))
}
