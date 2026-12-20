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
	// maxRateLimitWait caps the total time one request waits on 429 answers.
	maxRateLimitWait = 60 * time.Second
	// maxServerRetries is how often a 502, 503 or 504 answer is retried.
	maxServerRetries = 2
	// maxBackoff caps a single backoff without a Retry-After header.
	maxBackoff = 30 * time.Second
)

// retryTransport retries the reads this provider sends when Fly answers 429
// (rate limited) or 502, 503 or 504 (a gateway or the API is briefly down).
// A 429 waits for Retry-After, or backs off exponentially without one, until
// the request has waited maxRateLimitWait in total. A 5xx is retried
// maxServerRetries times with exponential backoff. Every request the provider
// sends is a read (GraphQL queries are POSTed, but never mutate), so repeating
// one is safe. retryablehttp's hooks carry no per-request state, so they
// cannot give the two answers separate budgets; this transport does.
type retryTransport struct {
	base        http.RoundTripper
	baseBackoff time.Duration
	maxWait     time.Duration
	sleep       func(ctx context.Context, d time.Duration) error
	now         func() time.Time
}

func newRetryTransport(base http.RoundTripper) *retryTransport {
	if base == nil {
		base = http.DefaultTransport
	}
	return &retryTransport{
		base:        base,
		baseBackoff: time.Second,
		maxWait:     maxRateLimitWait,
		sleep:       sleepContext,
		now:         time.Now,
	}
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

func (t *retryTransport) backoff(attempt int) time.Duration {
	d := t.baseBackoff << attempt
	if d <= 0 || d > maxBackoff {
		d = maxBackoff
	}
	return d
}

func (t *retryTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	var waited time.Duration
	serverRetries := 0
	for attempt := 0; ; attempt++ {
		send := req
		if attempt > 0 && req.Body != nil {
			if req.GetBody == nil {
				// The body cannot be replayed; give up with the last answer.
				return t.base.RoundTrip(req)
			}
			body, err := req.GetBody()
			if err != nil {
				return nil, err
			}
			send = req.Clone(req.Context())
			send.Body = body
		}

		resp, err := t.base.RoundTrip(send)
		if err != nil {
			return nil, err
		}

		var wait time.Duration
		switch resp.StatusCode {
		case http.StatusTooManyRequests:
			wait = retryAfter(resp.Header, t.now())
			if wait <= 0 {
				wait = t.backoff(attempt)
			}
			if waited+wait > t.maxWait {
				log.Warn().Str("url", req.URL.Path).Dur("waited", waited).Msg("fly.io API still rate limited, giving up")
				return resp, nil
			}
		case http.StatusBadGateway, http.StatusServiceUnavailable, http.StatusGatewayTimeout:
			if serverRetries >= maxServerRetries {
				return resp, nil
			}
			wait = t.backoff(serverRetries)
			if ra := retryAfter(resp.Header, t.now()); ra > wait && ra <= t.maxWait {
				wait = ra
			}
			serverRetries++
		default:
			return resp, nil
		}

		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 64<<10))
		resp.Body.Close()
		if err := t.sleep(req.Context(), wait); err != nil {
			return nil, err
		}
		waited += wait
	}
}

// retryAfter reads a Retry-After header, given either in seconds or as an HTTP
// date. It returns 0 when the header is absent or unreadable.
func retryAfter(h http.Header, now time.Time) time.Duration {
	s := h.Get("Retry-After")
	if s == "" {
		return 0
	}
	if secs, err := strconv.Atoi(s); err == nil {
		if secs < 0 {
			return 0
		}
		return time.Duration(secs) * time.Second
	}
	if at, err := http.ParseTime(s); err == nil {
		if d := at.Sub(now); d > 0 {
			return d
		}
	}
	return 0
}
