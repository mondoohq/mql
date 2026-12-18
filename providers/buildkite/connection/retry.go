// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package connection

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/rs/zerolog/log"
)

const (
	// maxRateLimitWait caps the total time one request waits across 429
	// answers before it gives up.
	maxRateLimitWait = 60 * time.Second
	// maxUnavailableRetries is how often a 502, 503 or 504 answer is retried.
	maxUnavailableRetries = 2
	// unavailableBackoff is the first wait after a 502, 503 or 504 answer; it
	// doubles on each retry.
	unavailableBackoff = time.Second
	// defaultRateLimitWait is the wait after a 429 answer that names no reset.
	defaultRateLimitWait = 5 * time.Second
	// maxDrain bounds how much of a discarded answer is read before retrying,
	// so the connection can be reused.
	maxDrain = 64 << 10
)

// RateLimitError is returned when the API keeps answering 429 past the
// retry budget. RetryAfter is the wait the last answer asked for.
type RateLimitError struct {
	RetryAfter time.Duration
}

func (e *RateLimitError) Error() string {
	return fmt.Sprintf("buildkite API: rate limited (HTTP 429), retry after %s", e.RetryAfter)
}

// retryTransport retries the transient answers of the Buildkite APIs: a 429
// after the wait its Retry-After or RateLimit-Reset header names, until
// maxRateLimitWait is spent, and a 502, 503 or 504 up to
// maxUnavailableRetries times with exponential backoff. Every call the
// provider makes is a read (GraphQL queries are POSTs that change nothing), so
// all of them are safe to repeat.
//
// A 429 that outlasts the budget comes back as a *RateLimitError instead of
// the answer: the REST SDK would otherwise retry it for up to 15 minutes on
// its own.
type retryTransport struct {
	base http.RoundTripper
	// sleep waits for d or until ctx ends. Tests replace it.
	sleep func(ctx context.Context, d time.Duration) error
}

func newRetryTransport(base http.RoundTripper) *retryTransport {
	if base == nil {
		base = http.DefaultTransport
	}
	return &retryTransport{base: base, sleep: sleepCtx}
}

func sleepCtx(ctx context.Context, d time.Duration) error {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}

func (t *retryTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	var waited time.Duration
	unavailable := 0
	for attempt := 0; ; attempt++ {
		r := req
		if attempt > 0 {
			r = req.Clone(req.Context())
			if req.Body != nil && req.Body != http.NoBody {
				if req.GetBody == nil {
					return nil, fmt.Errorf("buildkite API: cannot retry %s %s: request body cannot be replayed", req.Method, req.URL.Path)
				}
				body, err := req.GetBody()
				if err != nil {
					return nil, err
				}
				r.Body = body
			}
		}
		resp, err := t.base.RoundTrip(r)
		if err != nil {
			return nil, err
		}

		var wait time.Duration
		switch resp.StatusCode {
		case http.StatusTooManyRequests:
			wait = rateLimitWait(resp.Header)
			if waited+wait > maxRateLimitWait {
				discard(resp)
				return nil, &RateLimitError{RetryAfter: wait}
			}
			waited += wait
		case http.StatusBadGateway, http.StatusServiceUnavailable, http.StatusGatewayTimeout:
			if unavailable >= maxUnavailableRetries {
				return resp, nil
			}
			wait = unavailableBackoff << unavailable
			unavailable++
		default:
			return resp, nil
		}

		log.Debug().Int("status", resp.StatusCode).Dur("wait", wait).Str("path", req.URL.Path).
			Msg("buildkite> retrying request")
		discard(resp)
		if err := t.sleep(req.Context(), wait); err != nil {
			return nil, err
		}
	}
}

// discard reads a little of an answer that will not be used, so the
// connection can be reused, and closes it.
func discard(resp *http.Response) {
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, maxDrain))
	_ = resp.Body.Close()
}

// rateLimitWait returns how long a 429 answer asks the caller to wait. The
// REST API sends RateLimit-Reset (seconds until the window resets); a
// Retry-After header, in seconds or as an HTTP date, wins when present.
func rateLimitWait(h http.Header) time.Duration {
	if d := retryAfter(h); d > 0 {
		return d
	}
	if v := strings.TrimSpace(h.Get("Retry-After")); v != "" {
		if at, err := http.ParseTime(v); err == nil {
			if d := time.Until(at); d > 0 {
				return d
			}
			return time.Second
		}
	}
	if secs, err := strconv.Atoi(strings.TrimSpace(h.Get("RateLimit-Reset"))); err == nil && secs > 0 {
		return time.Duration(secs) * time.Second
	}
	return defaultRateLimitWait
}
