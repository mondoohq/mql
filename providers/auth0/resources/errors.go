// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"encoding/json"
	"errors"
	"strconv"
	"strings"
	"time"

	"github.com/auth0/go-auth0/v3/management/core"
	"go.mondoo.com/mql/llx"
)

// auth0APIError is what the Management API said when it refused a call: the
// HTTP status and, when the body is the usual JSON error object, its errorCode
// and message.
type auth0APIError struct {
	status  int
	code    string
	message string
	header  map[string][]string
}

// auth0ErrorOf extracts the Management API's answer from an SDK error. A
// transport failure (DNS, TLS, a dropped connection, a cancelled context)
// never produces a core.APIError, so it reports false and is never mistaken
// for an answer the server gave.
func auth0ErrorOf(err error) (auth0APIError, bool) {
	var apiErr *core.APIError
	if err == nil || !errors.As(err, &apiErr) || apiErr == nil || apiErr.StatusCode == 0 {
		return auth0APIError{}, false
	}
	res := auth0APIError{status: apiErr.StatusCode, header: apiErr.Header}
	if inner := apiErr.Unwrap(); inner != nil {
		var body struct {
			ErrorCode string `json:"errorCode"`
			Message   string `json:"message"`
		}
		if json.Unmarshal([]byte(inner.Error()), &body) == nil {
			res.code = body.ErrorCode
			res.message = body.Message
		}
	}
	return res, true
}

// featureUnavailable reports whether the API refused the call because the
// feature is not part of the tenant's plan or not enabled for the tenant, as
// opposed to the credentials lacking a scope.
func (e auth0APIError) featureUnavailable() bool {
	if e.status == 402 {
		return true
	}
	if e.status != 403 {
		return false
	}
	switch e.code {
	case "feature_not_enabled", "operation_not_supported":
		return true
	}
	msg := strings.ToLower(e.message)
	return strings.Contains(msg, "not enabled") || strings.Contains(msg, "not available")
}

// classifyAuth0Error wraps a failed Management API read in the error kind the
// server's answer supports (ADR 046): 401 is Unauthenticated, a refused scope
// is Forbidden (naming the scope the call needs), a feature outside the plan or
// not enabled for the tenant is NotApplicable, 429 is TooManyRequests and a
// 5xx is Unavailable. Anything else, including every transport failure, is
// returned as is, because an unclassified error is better than a wrong kind.
func classifyAuth0Error(err error, scope string) error {
	e, ok := auth0ErrorOf(err)
	if !ok {
		return err
	}
	switch {
	case e.status == 401:
		return llx.Unauthenticated(err)
	case e.featureUnavailable():
		return llx.NotApplicable(err)
	case e.status == 403:
		if scope != "" {
			return llx.Forbidden(err, llx.WithPermissions(scope))
		}
		return llx.Forbidden(err)
	case e.status == 429:
		var opts []llx.ErrorOption
		if d := retryAfter(e.header); d > 0 {
			opts = append(opts, llx.WithRetryAfter(d))
		}
		return llx.TooManyRequests(err, opts...)
	case e.status >= 500:
		return llx.Unavailable(err)
	}
	return err
}

// retryAfter reads the wait hint from a 429 response: Retry-After in seconds,
// or the X-RateLimit-Reset epoch Auth0 sends.
func retryAfter(header map[string][]string) time.Duration {
	get := func(k string) string {
		for hk, v := range header {
			if strings.EqualFold(hk, k) && len(v) > 0 {
				return v[0]
			}
		}
		return ""
	}
	if s, err := strconv.Atoi(get("Retry-After")); err == nil && s > 0 {
		return time.Duration(s) * time.Second
	}
	if reset, err := strconv.ParseInt(get("X-RateLimit-Reset"), 10, 64); err == nil && reset > 0 {
		if d := time.Until(time.Unix(reset, 0)); d > 0 {
			return d
		}
	}
	return 0
}

// isRefusal reports whether a classified error is a refusal (the scope is
// missing, or the feature is not available to the tenant) rather than a
// failure to reach the API.
func isRefusal(err error) bool {
	switch llx.KindOf(err) {
	case llx.ErrorKind_ERROR_KIND_FORBIDDEN, llx.ErrorKind_ERROR_KIND_NOT_APPLICABLE:
		return true
	}
	return false
}
