// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package connection

import (
	"context"
	"errors"
	"net"
	"net/http"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/llx"
)

func TestClassifyByStatus(t *testing.T) {
	// Synthetic: status codes from https://launchdarkly.com/docs/api,
	// "Authentication", "Rate limiting" and "Errors".
	apiErr := errors.New("api error")
	cases := []struct {
		status int
		want   llx.ErrorKind
	}{
		{http.StatusUnauthorized, llx.ErrorKind_ERROR_KIND_FORBIDDEN},
		{http.StatusForbidden, llx.ErrorKind_ERROR_KIND_FORBIDDEN},
		{http.StatusNotFound, llx.ErrorKind_ERROR_KIND_NOT_FOUND},
		{http.StatusTooManyRequests, llx.ErrorKind_ERROR_KIND_TOO_MANY_REQUESTS},
		{http.StatusInternalServerError, llx.ErrorKind_ERROR_KIND_UNAVAILABLE},
		{http.StatusServiceUnavailable, llx.ErrorKind_ERROR_KIND_UNAVAILABLE},
		{http.StatusBadRequest, llx.ErrorKind_ERROR_KIND_UNSPECIFIED},
	}
	for _, c := range cases {
		t.Run(http.StatusText(c.status), func(t *testing.T) {
			err := Classify(apiErr, &http.Response{StatusCode: c.status, Header: http.Header{}}, "")
			assert.Equal(t, c.want, llx.KindOf(err))
			assert.ErrorIs(t, err, apiErr)
		})
	}
}

func TestClassifyRefusalIsNotAssetScoped(t *testing.T) {
	// A 401 after connect refuses one call, so it must not end the scan of
	// the whole account.
	err := Classify(errors.New("401"), &http.Response{StatusCode: http.StatusUnauthorized, Header: http.Header{}}, "")
	var e *llx.Error
	require.ErrorAs(t, err, &e)
	assert.NotEqual(t, llx.ErrorScope_ERROR_SCOPE_ASSET, e.Scope)
}

func TestClassifyNilError(t *testing.T) {
	assert.NoError(t, Classify(nil, &http.Response{StatusCode: http.StatusForbidden}, ""))
}

func TestClassifyTransportErrors(t *testing.T) {
	refused := &net.OpError{Op: "dial", Net: "tcp", Err: errors.New("connection refused")}
	assert.Equal(t, llx.ErrorKind_ERROR_KIND_UNAVAILABLE, llx.KindOf(Classify(refused, nil, "")))

	dns := &net.DNSError{Err: "no such host", Name: "app.example.invalid"}
	assert.Equal(t, llx.ErrorKind_ERROR_KIND_UNAVAILABLE, llx.KindOf(Classify(dns, nil, "")))

	// A canceled request is not an unreachable instance.
	assert.Equal(t, llx.ErrorKind_ERROR_KIND_UNSPECIFIED, llx.KindOf(Classify(context.Canceled, nil, "")))
}

func TestRetryAfter(t *testing.T) {
	now := time.UnixMilli(1_700_000_000_000)
	cases := []struct {
		name    string
		headers map[string]string
		want    time.Duration
		ok      bool
	}{
		{"retry-after seconds", map[string]string{"Retry-After": "30"}, 30 * time.Second, true},
		{"reset epoch millis", map[string]string{"X-Ratelimit-Reset": "1700000005000"}, 5 * time.Second, true},
		{"retry-after wins", map[string]string{"Retry-After": "2", "X-Ratelimit-Reset": "1700000005000"}, 2 * time.Second, true},
		{"reset in the past", map[string]string{"X-Ratelimit-Reset": "1699999999000"}, 0, true},
		{"malformed", map[string]string{"Retry-After": "soon"}, 0, false},
		{"none", map[string]string{}, 0, false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			h := http.Header{}
			for k, v := range c.headers {
				h.Set(k, v)
			}
			got, ok := retryAfter(h, now)
			assert.Equal(t, c.ok, ok)
			assert.Equal(t, c.want, got)
		})
	}
}

// apiError builds the error the LaunchDarkly client returns for an answer
// with the given body.
type apiError struct{ body string }

func (e apiError) Error() string { return "api error" }
func (e apiError) Body() []byte  { return []byte(e.body) }

func TestPlanGated(t *testing.T) {
	// Synthetic: the API reference documents the {"code","message"} error
	// shape but not the wording for a plan-gated feature; no account showed
	// these messages.
	cases := []struct {
		name string
		err  error
		want bool
	}{
		{"enterprise feature", apiError{`{"code":"forbidden","message":"IP allowlist is an Enterprise feature"}`}, true},
		{"upgrade plan", apiError{`{"code":"forbidden","message":"Please upgrade your plan to access this resource"}`}, true},
		{"not enabled", apiError{`{"code":"not_found","message":"This feature is not enabled for your account"}`}, true},
		{"plain refusal", apiError{`{"code":"forbidden","message":"Access to the requested resource was denied"}`}, false},
		{"not json", apiError{`<html>forbidden</html>`}, false},
		{"no body", errors.New("403 Forbidden"), false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			assert.Equal(t, c.want, planGated(c.err))
		})
	}
}

func TestClassifyPlanGated(t *testing.T) {
	// Synthetic: see TestPlanGated.
	gated := apiError{`{"code":"forbidden","message":"IP allowlist is an Enterprise feature"}`}
	for _, status := range []int{http.StatusForbidden, http.StatusNotFound} {
		err := Classify(gated, &http.Response{StatusCode: status, Header: http.Header{}}, "viewIpAllowlist")
		assert.Equal(t, llx.ErrorKind_ERROR_KIND_NOT_APPLICABLE, llx.KindOf(err), http.StatusText(status))
	}
	refused := apiError{`{"code":"forbidden","message":"Access to the requested resource was denied"}`}
	err := Classify(refused, &http.Response{StatusCode: http.StatusForbidden, Header: http.Header{}}, "viewIpAllowlist")
	var e *llx.Error
	require.ErrorAs(t, err, &e)
	assert.Equal(t, llx.ErrorKind_ERROR_KIND_FORBIDDEN, e.Kind)
	assert.Equal(t, []string{"viewIpAllowlist"}, e.Permissions)
}
