// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package connection

import (
	"context"
	"io"
	"net/http"
	"strconv"
	"time"

	"github.com/rs/zerolog/log"
)

const (
	// maxServerErrorRetries is how often a 502, 503 or 504 is retried.
	maxServerErrorRetries = 2
	// maxRetryWait caps the total time one request waits between attempts.
	maxRetryWait = 60 * time.Second
	// baseBackoff is the first wait, doubled on each further attempt.
	baseBackoff = 500 * time.Millisecond
	// maxDrain bounds how much of a refused answer is read to reuse the
	// connection.
	maxDrain = 64 << 10
)

// retryTransport retries the reads of the Nomad API that the server refused
// for a passing reason: 429 (rate limited) as long as the waits stay under
// maxRetryWait, honoring Retry-After, and 502, 503 and 504 up to
// maxServerErrorRetries times with exponential backoff. Only GET and HEAD
// requests are retried; every call of the provider is one of them.
type retryTransport struct {
	base    http.RoundTripper
	maxWait time.Duration
	backoff time.Duration
	sleep   func(ctx context.Context, d time.Duration) error
}

func newRetryTransport(base http.RoundTripper) *retryTransport {
	return &retryTransport{base: base, maxWait: maxRetryWait, backoff: baseBackoff, sleep: sleepContext}
}

func sleepContext(ctx context.Context, d time.Duration) error {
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
	if req.Method != http.MethodGet && req.Method != http.MethodHead {
		return t.base.RoundTrip(req)
	}
	var waited time.Duration
	serverErrors := 0
	for attempt := 0; ; attempt++ {
		resp, err := t.base.RoundTrip(req)
		if err != nil {
			return resp, err
		}
		var wait time.Duration
		switch resp.StatusCode {
		case http.StatusTooManyRequests:
			wait = retryAfter(resp.Header.Get("Retry-After"), time.Now())
			if wait <= 0 {
				wait = t.backoff << attempt
			}
		case http.StatusBadGateway, http.StatusServiceUnavailable, http.StatusGatewayTimeout:
			if serverErrors >= maxServerErrorRetries {
				return resp, nil
			}
			serverErrors++
			wait = t.backoff << attempt
		default:
			return resp, nil
		}
		if waited+wait > t.maxWait {
			log.Debug().Int("status", resp.StatusCode).Str("path", req.URL.Path).Msg("nomad> giving up retrying")
			return resp, nil
		}
		_, _ = io.CopyN(io.Discard, resp.Body, maxDrain)
		resp.Body.Close()
		log.Debug().Int("status", resp.StatusCode).Str("path", req.URL.Path).Dur("wait", wait).Msg("nomad> retrying request")
		if err := t.sleep(req.Context(), wait); err != nil {
			return nil, err
		}
		waited += wait
	}
}

// retryAfter reads a Retry-After header, in seconds or as an HTTP date. It
// returns 0 when the header is absent or unreadable.
func retryAfter(value string, now time.Time) time.Duration {
	if value == "" {
		return 0
	}
	if secs, err := strconv.Atoi(value); err == nil {
		if secs < 0 {
			return 0
		}
		return time.Duration(secs) * time.Second
	}
	if at, err := http.ParseTime(value); err == nil {
		if d := at.Sub(now); d > 0 {
			return d
		}
	}
	return 0
}
