// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package connection

import (
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"strconv"
	"strings"
	"time"

	"go.mondoo.com/mql/llx"
)

// Classify turns a failed API call into an error of the kind LaunchDarkly's
// answer shows (ADR 046). resp is the response of the call, nil when there
// was none. action names the role action the call needs, for example
// "viewProject", empty when it is not known.
func Classify(err error, resp *http.Response, action string) error {
	if err == nil {
		return nil
	}
	if resp == nil {
		return transportError(err)
	}
	var opts []llx.ErrorOption
	if action != "" {
		opts = append(opts, llx.WithPermissions(action))
	}
	switch status := resp.StatusCode; {
	case status == http.StatusUnauthorized:
		// LaunchDarkly answers 401 both for a token it does not accept and
		// for a call the token's role does not allow
		// (https://launchdarkly.com/docs/api, "Authentication"). The scan
		// verified the token at connect, so a 401 here is a refusal of this
		// call only, never of the whole asset.
		return llx.Forbidden(err, opts...)
	case status == http.StatusForbidden:
		if planGated(err) {
			return llx.NotApplicable(err)
		}
		return llx.Forbidden(err, opts...)
	case status == http.StatusNotFound:
		if planGated(err) {
			return llx.NotApplicable(err)
		}
		return llx.NotFound(err)
	case status == http.StatusTooManyRequests:
		if d, ok := retryAfter(resp.Header, time.Now()); ok {
			return llx.TooManyRequests(err, llx.WithRetryAfter(d))
		}
		return llx.TooManyRequests(err)
	case status >= 500:
		return llx.Unavailable(err)
	default:
		return err
	}
}

// planGatedPhrases are parts of the message of a LaunchDarkly error answer
// that say the feature is not part of the account's plan or not turned on
// for the account, as opposed to a refusal of the caller.
var planGatedPhrases = []string{
	"not available on your plan",
	"not included in your plan",
	"upgrade your plan",
	"plan does not",
	"enterprise feature",
	"feature is not enabled",
	"feature not enabled",
	"not enabled for this account",
	"not enabled for your account",
	"not available for this account",
	"not available for your account",
	"beta access",
}

// planGated reports whether a LaunchDarkly error answer says the feature is
// not available to the account. LaunchDarkly answers errors as
// {"code": ..., "message": ...} (https://launchdarkly.com/docs/api,
// "Errors"); a body that is not such an answer is not plan gated.
func planGated(err error) bool {
	var withBody interface{ Body() []byte }
	if !errors.As(err, &withBody) {
		return false
	}
	var body struct {
		Code    string `json:"code"`
		Message string `json:"message"`
	}
	if json.Unmarshal(withBody.Body(), &body) != nil {
		return false
	}
	text := strings.ToLower(body.Code + " " + body.Message)
	for _, p := range planGatedPhrases {
		if strings.Contains(text, p) {
			return true
		}
	}
	return false
}

// retryAfter reads how long to wait before the next call from a 429 answer.
// Retry-After, in seconds, wins when it is present; otherwise
// X-Ratelimit-Reset, the end of the rate limit window in Unix epoch
// milliseconds, gives the wait (https://launchdarkly.com/docs/api,
// "Rate limiting").
func retryAfter(h http.Header, now time.Time) (time.Duration, bool) {
	if v := strings.TrimSpace(h.Get("Retry-After")); v != "" {
		if secs, err := strconv.Atoi(v); err == nil && secs >= 0 {
			return time.Duration(secs) * time.Second, true
		}
	}
	if v := strings.TrimSpace(h.Get("X-Ratelimit-Reset")); v != "" {
		if ms, err := strconv.ParseInt(v, 10, 64); err == nil && ms > 0 {
			d := time.UnixMilli(ms).Sub(now)
			if d < 0 {
				d = 0
			}
			return d, true
		}
	}
	return 0, false
}

// transportError classifies a request that got no answer. A timeout, a
// refused connection or a failed lookup means the instance is not reachable.
// Anything else, a failed TLS handshake for one, is returned as it is.
func transportError(err error) error {
	var netErr net.Error
	if errors.As(err, &netErr) && netErr.Timeout() {
		return llx.Unavailable(err)
	}
	var opErr *net.OpError
	if errors.As(err, &opErr) {
		return llx.Unavailable(err)
	}
	var dnsErr *net.DNSError
	if errors.As(err, &dnsErr) {
		return llx.Unavailable(err)
	}
	return err
}
