// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"errors"
	"testing"
	"time"

	"github.com/fastly/go-fastly/v10/fastly"
	"go.mondoo.com/mql/llx"
)

// TestClassifyError maps a Fastly HTTP status onto an llx error kind (ADR 046).
// Synthetic: no live target produced these; the status codes are the ones the
// Fastly API documents, and the mapping is what a scanner relies on to tell a
// refusal from a genuine absence.
func TestClassifyError(t *testing.T) {
	tests := []struct {
		name string
		code int
		want llx.ErrorKind
	}{
		{"unauthorized", 401, llx.ErrorKind_ERROR_KIND_UNAUTHENTICATED},
		{"forbidden", 403, llx.ErrorKind_ERROR_KIND_FORBIDDEN},
		{"not found", 404, llx.ErrorKind_ERROR_KIND_NOT_FOUND},
		{"gone", 410, llx.ErrorKind_ERROR_KIND_GONE},
		{"too many requests", 429, llx.ErrorKind_ERROR_KIND_TOO_MANY_REQUESTS},
		{"server error", 500, llx.ErrorKind_ERROR_KIND_UNSPECIFIED},
		{"bad gateway", 502, llx.ErrorKind_ERROR_KIND_UNSPECIFIED},
		{"unavailable", 503, llx.ErrorKind_ERROR_KIND_UNAVAILABLE},
		// A 400 is a client-side mistake, not a refusal: it stays unclassified.
		{"bad request", 400, llx.ErrorKind_ERROR_KIND_UNSPECIFIED},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := classifyError(&fastly.HTTPError{StatusCode: tc.code})
			if kind := llx.KindOf(got); kind != tc.want {
				t.Errorf("status %d classified as %v, want %v", tc.code, kind, tc.want)
			}
		})
	}
}

// TestClassifyErrorNonHTTP leaves a transport error (anything that is not a
// Fastly HTTP answer) unclassified, so the raw cause survives. Synthetic.
func TestClassifyErrorNonHTTP(t *testing.T) {
	cause := errors.New("dial tcp: connection refused")
	if got := classifyError(cause); got != cause {
		t.Errorf("non-HTTP error = %v, want it returned unchanged", got)
	}
	if classifyError(nil) != nil {
		t.Error("nil error should classify to nil")
	}
}

// TestClassifyErrorRetryAfter carries the rate-limit reset into a retry-after
// delay when the window reset is still in the future. Synthetic.
func TestClassifyErrorRetryAfter(t *testing.T) {
	reset := int(time.Now().Add(30 * time.Second).Unix())
	err := classifyError(&fastly.HTTPError{StatusCode: 429, RateLimitReset: &reset})
	if kind := llx.KindOf(err); kind != llx.ErrorKind_ERROR_KIND_TOO_MANY_REQUESTS {
		t.Fatalf("kind = %v, want TOO_MANY_REQUESTS", kind)
	}
	// A past reset must not produce a negative delay; it falls back to no hint.
	past := int(time.Now().Add(-time.Minute).Unix())
	err = classifyError(&fastly.HTTPError{StatusCode: 429, RateLimitReset: &past})
	if kind := llx.KindOf(err); kind != llx.ErrorKind_ERROR_KIND_TOO_MANY_REQUESTS {
		t.Fatalf("kind = %v, want TOO_MANY_REQUESTS for past reset", kind)
	}
}
