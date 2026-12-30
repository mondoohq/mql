// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package connection

import (
	"context"
	"errors"
	"net/http"
	"net/url"

	"go.mondoo.com/mql/llx"
)

type statusKey struct{}

// WithStatus returns a context that records the HTTP status of the last
// response to a request made with it. The Shodan client library turns an error
// response into its message only, so this is the one way to tell a refusal
// from an outage.
func WithStatus(ctx context.Context) (context.Context, *int) {
	status := new(int)
	return context.WithValue(ctx, statusKey{}, status), status
}

type statusTransport struct {
	base http.RoundTripper
}

func (t statusTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	status, _ := req.Context().Value(statusKey{}).(*int)
	if status != nil {
		// a request that gets no answer must not keep the previous status
		*status = 0
	}
	resp, err := t.base.RoundTrip(req)
	if status != nil && resp != nil {
		*status = resp.StatusCode
	}
	return resp, err
}

// NewHTTPClient returns an HTTP client that supports WithStatus.
func NewHTTPClient(base http.RoundTripper) *http.Client {
	return &http.Client{Transport: statusTransport{base: base}}
}

// APIError prepares an error of the Shodan client library for a query result.
// A transport error carries the request URL, and with it the API key, so the
// query string is removed. A 403 is classified as a refusal.
func APIError(status int, err error) error {
	if err == nil {
		return nil
	}
	var urlErr *url.Error
	if errors.As(err, &urlErr) {
		safeURL := ""
		if u, parseErr := url.Parse(urlErr.URL); parseErr == nil {
			u.RawQuery = ""
			safeURL = u.String()
		}
		return &url.Error{Op: urlErr.Op, URL: safeURL, Err: urlErr.Err}
	}
	if status == http.StatusForbidden {
		return llx.Forbidden(err)
	}
	return err
}

// IsRefused reports whether Shodan declined a request because of the plan or
// the rights of the API key. A 401 is not one: a key that is no longer valid
// says nothing about the data.
func IsRefused(status int) bool {
	return status == http.StatusPaymentRequired || status == http.StatusForbidden
}
