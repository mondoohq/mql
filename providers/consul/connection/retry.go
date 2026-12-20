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
	// maxRateLimitWait caps the time one request spends waiting out 429
	// answers. Consul's request rate limiter tells the caller when to come
	// back; a wait longer than this means the agent is overloaded for longer
	// than a scan should stall, and the 429 is returned.
	maxRateLimitWait = 60 * time.Second
	// maxRateLimitRetries caps the 429 retries of one request, so an agent
	// sending a zero Retry-After cannot keep a request looping.
	maxRateLimitRetries = 5
	// maxServerErrorRetries is how often a 502, 503 or 504 is retried. Those
	// come from a leader election or a proxy in front of the agent and usually
	// clear within a second or two.
	maxServerErrorRetries = 2
	// baseBackoff is the first wait between retries when the agent names none.
	baseBackoff = 500 * time.Millisecond
	// drainLimit bounds how much of a discarded response body is read to let
	// the connection be reused.
	drainLimit = 64 << 10
)

// retryTransport retries the reads Consul answers with a rate limit or a
// passing server error. Only GET and HEAD are retried: every call this provider
// makes is a read, and a request that may change state is never sent twice.
type retryTransport struct {
	next  http.RoundTripper
	sleep func(ctx context.Context, d time.Duration) error
	now   func() time.Time
}

func newRetryTransport(next http.RoundTripper) *retryTransport {
	if next == nil {
		next = http.DefaultTransport
	}
	return &retryTransport{next: next, sleep: sleepContext, now: time.Now}
}

func (t *retryTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	if req.Method != http.MethodGet && req.Method != http.MethodHead {
		return t.next.RoundTrip(req)
	}

	var (
		waited        time.Duration
		rateRetries   int
		serverRetries int
	)
	for {
		resp, err := t.next.RoundTrip(req)
		if err != nil {
			return resp, err
		}

		var wait time.Duration
		switch resp.StatusCode {
		case http.StatusTooManyRequests:
			if rateRetries >= maxRateLimitRetries {
				return resp, nil
			}
			wait = retryAfter(resp.Header, t.now())
			if wait <= 0 {
				wait = baseBackoff << rateRetries
			}
			if waited+wait > maxRateLimitWait {
				return resp, nil
			}
			rateRetries++
		case http.StatusBadGateway, http.StatusServiceUnavailable, http.StatusGatewayTimeout:
			if serverRetries >= maxServerErrorRetries {
				return resp, nil
			}
			wait = baseBackoff << serverRetries
			serverRetries++
		default:
			return resp, nil
		}

		log.Debug().Int("status", resp.StatusCode).Dur("wait", wait).Str("path", req.URL.Path).Msg("consul> retrying request")
		drainAndClose(resp.Body)
		if err := t.sleep(req.Context(), wait); err != nil {
			return nil, err
		}
		waited += wait
	}
}

// retryAfter reads the Retry-After header, in seconds or as an HTTP date. A
// missing or unreadable header gives zero.
func retryAfter(h http.Header, now time.Time) time.Duration {
	value := h.Get("Retry-After")
	if value == "" {
		return 0
	}
	if seconds, err := strconv.Atoi(value); err == nil {
		if seconds < 0 {
			return 0
		}
		return time.Duration(seconds) * time.Second
	}
	if at, err := http.ParseTime(value); err == nil {
		if d := at.Sub(now); d > 0 {
			return d
		}
	}
	return 0
}

func drainAndClose(body io.ReadCloser) {
	if body == nil {
		return
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(body, drainLimit))
	_ = body.Close()
}

func sleepContext(ctx context.Context, d time.Duration) error {
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}
