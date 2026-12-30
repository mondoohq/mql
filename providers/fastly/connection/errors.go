// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package connection

import (
	"errors"
	"net/http"
	"time"

	"github.com/fastly/go-fastly/v10/fastly"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
)

// Classify turns a Fastly API failure into an llx error kind (ADR 046) so
// a refusal surfaces as a typed error rather than a null or a raw message. An
// API that cannot be reached is unavailable. Anything else that is not an HTTP
// answer from the API (a timeout, a client-side error) is returned
// unclassified: a wrong kind is worse than none.
func Classify(err error) error {
	if err == nil {
		return nil
	}
	var httpErr *fastly.HTTPError
	if !errors.As(err, &httpErr) {
		return plugin.ClassifyTransport(err)
	}
	switch {
	case httpErr.StatusCode == http.StatusUnauthorized:
		// The token is wrong at connect, or was revoked mid-scan. Every later
		// call fails the same way, so the whole asset is answered with this
		// error.
		return llx.Unauthenticated(err, llx.WithScope(llx.ErrorScope_ERROR_SCOPE_ASSET, ""))
	case httpErr.StatusCode == http.StatusForbidden:
		// The token authenticated but lacks the scope for this call.
		return llx.Forbidden(err)
	case httpErr.StatusCode == http.StatusNotFound:
		return llx.NotFound(err)
	case httpErr.StatusCode == http.StatusGone:
		return llx.Gone(err)
	case httpErr.StatusCode == http.StatusTooManyRequests:
		// Fastly reports the window reset as a Unix timestamp; turn it into a
		// delay when it is still in the future.
		if httpErr.RateLimitReset != nil {
			if d := time.Until(time.Unix(int64(*httpErr.RateLimitReset), 0)); d > 0 {
				return llx.TooManyRequests(err, llx.WithRetryAfter(d))
			}
		}
		return llx.TooManyRequests(err)
	case httpErr.StatusCode >= 500:
		return plugin.ClassifyHTTPStatus(err, httpErr.StatusCode, nil)
	}
	return err
}
