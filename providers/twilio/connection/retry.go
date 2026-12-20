// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package connection

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"math"
	"net"
	"net/http"
	"strconv"
	"sync/atomic"
	"time"

	"github.com/hashicorp/go-retryablehttp"
	"github.com/rs/zerolog/log"
	"go.mondoo.com/mql/logger/zerologadapter"
)

// Retry budget. Every call the provider makes is a read, so retrying is safe.
// A 429 is retried up to maxRetries times, each wait honouring Retry-After but
// capped at maxRetryWait, which bounds the total wait at about a minute. A
// 502, 503 or 504 is retried at most maxServerErrorRetries times with
// exponential backoff.
const (
	maxRetries            = 3
	maxServerErrorRetries = 2
	maxRetryWait          = 20 * time.Second
	minRetryWait          = 1 * time.Second
	maxBackoffWait        = 8 * time.Second
)

type serverErrorRetriesKey struct{}

// withRetryBudget gives a request its own count of 5xx retries, which
// checkRetry reads.
func withRetryBudget(ctx context.Context) context.Context {
	return context.WithValue(ctx, serverErrorRetriesKey{}, new(atomic.Int32))
}

// checkRetry retries a 429 and a 502, 503 or 504, and a request that failed
// before an answer arrived, unless that failure is permanent. A canceled
// context is never retried.
func checkRetry(ctx context.Context, resp *http.Response, err error) (bool, error) {
	if ctx.Err() != nil {
		return false, ctx.Err()
	}
	if err != nil {
		return !permanentTransportError(err), nil
	}
	switch resp.StatusCode {
	case http.StatusTooManyRequests:
		return true, nil
	case http.StatusBadGateway, http.StatusServiceUnavailable, http.StatusGatewayTimeout:
		if n, ok := ctx.Value(serverErrorRetriesKey{}).(*atomic.Int32); ok && n.Add(1) > maxServerErrorRetries {
			return false, nil
		}
		return true, nil
	}
	return false, nil
}

// permanentTransportError reports whether a request failed in a way a retry
// cannot fix: the host name does not exist, or the server's certificate is not
// trusted. Retrying those only delays the error.
func permanentTransportError(err error) bool {
	var dnsErr *net.DNSError
	if errors.As(err, &dnsErr) && dnsErr.IsNotFound {
		return true
	}
	var unknownAuthority x509.UnknownAuthorityError
	var hostname x509.HostnameError
	var invalid x509.CertificateInvalidError
	var verification *tls.CertificateVerificationError
	return errors.As(err, &unknownAuthority) || errors.As(err, &hostname) ||
		errors.As(err, &invalid) || errors.As(err, &verification)
}

// backoff waits as long as Retry-After asks, capped at maxRetryWait, and
// otherwise backs off exponentially from minRetryWait to maxBackoffWait.
func backoff(minWait, maxWait time.Duration, attempt int, resp *http.Response) time.Duration {
	if resp != nil && (resp.StatusCode == http.StatusTooManyRequests || resp.StatusCode == http.StatusServiceUnavailable) {
		if d := retryAfter(resp.Header.Get("Retry-After"), time.Now()); d > 0 {
			return min(d, maxRetryWait)
		}
	}
	wait := time.Duration(math.Pow(2, float64(attempt))) * minWait
	if wait > maxWait || wait <= 0 {
		return maxWait
	}
	return wait
}

// retryAfter reads a Retry-After header, in seconds or as an HTTP date. A
// missing or unreadable value is 0.
func retryAfter(v string, now time.Time) time.Duration {
	if v == "" {
		return 0
	}
	if s, err := strconv.Atoi(v); err == nil {
		if s <= 0 {
			return 0
		}
		return time.Duration(s) * time.Second
	}
	if t, err := http.ParseTime(v); err == nil {
		if d := t.Sub(now); d > 0 {
			return d
		}
	}
	return 0
}

// newHTTPClient returns a client that retries rate-limited and transient
// failures. The last response is passed through when the retries run out, so
// the caller still sees the status and Twilio's error body.
// minWait is the first backoff step; tests shorten it.
func newHTTPClient(minWait time.Duration) *http.Client {
	rc := retryablehttp.NewClient()
	rc.RetryMax = maxRetries
	rc.RetryWaitMin = minWait
	rc.RetryWaitMax = maxBackoffWait
	rc.CheckRetry = checkRetry
	rc.Backoff = backoff
	rc.ErrorHandler = retryablehttp.PassthroughErrorHandler
	rc.Logger = zerologadapter.New(log.Logger)
	// Per attempt, so the retry budget is not cut short by one slow attempt.
	rc.HTTPClient.Timeout = 60 * time.Second
	c := rc.StandardClient()
	// Four attempts of 60s plus about a minute of waiting.
	c.Timeout = 5 * time.Minute
	return c
}
