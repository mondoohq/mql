// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package connection

import (
	"context"
	"net/http"
	"time"

	"github.com/hashicorp/go-retryablehttp"
)

const (
	// retryMax bounds how often one request is repeated after a 429, a 502,
	// 503 or 504, or a connection failure.
	retryMax = 3
	// retryWaitMin and retryWaitMax bound each wait. With retryMax retries the
	// total wait of one request stays within about a minute.
	retryWaitMin = time.Second
	retryWaitMax = 20 * time.Second
	// attemptTimeout bounds one attempt.
	attemptTimeout = 60 * time.Second
)

// newRetryTransport returns the transport every API client sends through. The
// SDK retries only the RequestLimitExceeded answer, and retries network
// failures only for requests that carry a ClientToken, which no read does.
// This transport covers the rest: an HTTP 429 (honouring Retry-After), a 502,
// 503 or 504 from the gateway, and a connection failure, with exponential
// backoff. Every call the provider makes is a read, so repeating it is safe.
func newRetryTransport() http.RoundTripper {
	return newRetryTransportWith(retryWaitMin, retryWaitMax)
}

func newRetryTransportWith(waitMin, waitMax time.Duration) http.RoundTripper {
	rc := retryablehttp.NewClient()
	rc.RetryMax = retryMax
	rc.RetryWaitMin = waitMin
	rc.RetryWaitMax = waitMax
	rc.Logger = nil
	rc.HTTPClient.Timeout = attemptTimeout
	rc.CheckRetry = checkRetry
	// Hand the last answer to the SDK after the final attempt, so it reports
	// the API's own error instead of "giving up after N attempts".
	rc.ErrorHandler = retryablehttp.PassthroughErrorHandler
	return &retryablehttp.RoundTripper{Client: rc}
}

// checkRetry repeats a connection failure, a 429, and a 502, 503 or 504. A
// 500 or any 4xx other than 429 is the API's answer and is returned as is.
func checkRetry(ctx context.Context, resp *http.Response, err error) (bool, error) {
	if ctx.Err() != nil {
		return false, ctx.Err()
	}
	if err != nil {
		return retryablehttp.DefaultRetryPolicy(ctx, resp, err)
	}
	switch resp.StatusCode {
	case http.StatusTooManyRequests, http.StatusBadGateway, http.StatusServiceUnavailable, http.StatusGatewayTimeout:
		return true, nil
	}
	return false, nil
}
