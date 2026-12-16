// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package connection

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/upstream"
)

// maxResponseBytes bounds one API answer. The largest is the job tree of a
// controller with many thousands of jobs.
const maxResponseBytes = 64 << 20

// Client reads the Jenkins remote access API (the /api/json endpoints) with
// GET requests and HTTP Basic auth. It never writes to the controller.
type Client struct {
	base  string // base URL without a trailing slash and without credentials
	user  string
	token string
	http  *http.Client
}

// ClientOptions configure a Client.
type ClientOptions struct {
	BaseURL string
	User    string
	Token   string
	// Insecure skips the verification of the controller's TLS certificate.
	Insecure bool
}

// NewClient builds a client for the controller at opts.BaseURL. It uses mql's
// standard HTTP client, which carries timeouts for the dial, the TLS handshake
// and the whole request, and selects a proxy from the environment and the
// operating system's settings.
func NewClient(opts ClientOptions) *Client {
	httpClient := upstream.DefaultHttpClient()
	if transport, ok := httpClient.Transport.(*http.Transport); ok {
		tlsConf := &tls.Config{MinVersion: tls.VersionTLS12}
		if opts.Insecure {
			// Only on the user's --insecure flag, for a controller behind a
			// certificate the client cannot verify. Off by default.
			tlsConf.InsecureSkipVerify = true
		}
		transport.TLSClientConfig = tlsConf
	}
	return &Client{
		base:  strings.TrimRight(opts.BaseURL, "/"),
		user:  opts.User,
		token: opts.Token,
		http:  httpClient,
	}
}

// APIError is an answer of the Jenkins API with a status that is not a
// success.
type APIError struct {
	StatusCode int
	Endpoint   string
}

func (e *APIError) Error() string {
	switch e.StatusCode {
	case http.StatusUnauthorized:
		return fmt.Sprintf("Jenkins rejected the credentials for %s (401): check the user and API token", e.Endpoint)
	case http.StatusForbidden:
		return fmt.Sprintf("the Jenkins user may not read %s (403): it needs a permission it does not have", e.Endpoint)
	case http.StatusNotFound:
		return fmt.Sprintf("Jenkins has no %s (404)", e.Endpoint)
	default:
		return fmt.Sprintf("Jenkins returned %d %s for %s", e.StatusCode, http.StatusText(e.StatusCode), e.Endpoint)
	}
}

// GetJSON reads the /api/json view of endpoint into out and returns the
// response headers. endpoint is an already escaped path below the base URL,
// such as "/" or "/job/team-a/job/sub%20dir". A status that is not a success
// is returned as a classified error (see responseError) instead of being
// decoded.
func (c *Client) GetJSON(ctx context.Context, endpoint string, out any, query map[string]string) (http.Header, error) {
	header, body, err := c.get(ctx, endpoint, query)
	if err != nil {
		return header, err
	}
	if err := json.Unmarshal(body, out); err != nil {
		return header, llx.MalformedData(fmt.Errorf("cannot decode the answer of Jenkins for %s: %w", endpoint, err))
	}
	return header, nil
}

func (c *Client) get(ctx context.Context, endpoint string, query map[string]string) (http.Header, []byte, error) {
	target := c.base + strings.TrimRight(endpoint, "/") + "/api/json"
	if len(query) != 0 {
		values := url.Values{}
		for k, v := range query {
			values.Set(k, v)
		}
		target += "?" + values.Encode()
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, target, nil)
	if err != nil {
		return nil, nil, err
	}
	req.SetBasicAuth(c.user, c.token)
	req.Header.Set("Accept", "application/json")

	resp, err := c.http.Do(req)
	if err != nil {
		return nil, nil, transportError(err)
	}
	defer resp.Body.Close()

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		// The body of a refusal is an HTML page: nothing in it is read.
		return resp.Header, nil, responseError(resp, endpoint)
	}

	body, err := io.ReadAll(io.LimitReader(resp.Body, maxResponseBytes+1))
	if err != nil {
		return resp.Header, nil, transportError(err)
	}
	if len(body) > maxResponseBytes {
		return resp.Header, nil, llx.MalformedData(fmt.Errorf("the answer of Jenkins for %s is larger than %d bytes", endpoint, maxResponseBytes))
	}
	return resp.Header, body, nil
}

// responseError classifies an answer that is not a success by what Jenkins
// said.
func responseError(resp *http.Response, endpoint string) error {
	apiErr := &APIError{StatusCode: resp.StatusCode, Endpoint: endpoint}
	switch status := resp.StatusCode; {
	case status == http.StatusUnauthorized:
		// The user or the token is not accepted, so every call on the
		// connection fails the same way.
		return llx.Unauthenticated(apiErr, llx.WithScope(llx.ErrorScope_ERROR_SCOPE_ASSET, ""))
	case status == http.StatusForbidden:
		return llx.Forbidden(apiErr)
	case status == http.StatusNotFound:
		// Jenkins answers 404 for an endpoint that does not exist and for one
		// it hides from the user. Only the caller can tell which.
		return llx.NotFound(apiErr)
	case status == http.StatusTooManyRequests:
		var opts []llx.ErrorOption
		if secs, err := strconv.Atoi(strings.TrimSpace(resp.Header.Get("Retry-After"))); err == nil && secs >= 0 {
			opts = append(opts, llx.WithRetryAfter(time.Duration(secs)*time.Second))
		}
		return llx.TooManyRequests(apiErr, opts...)
	case status >= 500:
		return llx.Unavailable(apiErr)
	default:
		return apiErr
	}
}

// transportError classifies a request that got no answer. A timeout, a
// refused connection or a failed lookup means the controller is not
// reachable. A failed TLS handshake is not that: the server answered and its
// certificate was not accepted, which the caller has to see as it is.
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

// IsNotFound reports whether err is a 404 of the Jenkins API.
func IsNotFound(err error) bool {
	return llx.KindOf(err) == llx.ErrorKind_ERROR_KIND_NOT_FOUND
}

// WithPermissions names the Jenkins permissions a refused read needed. It
// returns err unchanged unless err is a refusal (403).
func WithPermissions(err error, permissions ...string) error {
	var e *llx.Error
	if !errors.As(err, &e) || e.Kind != llx.ErrorKind_ERROR_KIND_FORBIDDEN {
		return err
	}
	e.Permissions = append(e.Permissions, permissions...)
	return err
}
