// Copyright Mondoo, Inc. 2024, 2027
// SPDX-License-Identifier: BUSL-1.1

package connection

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
)

// pageSize is the largest page the Twilio list endpoints accept.
const pageSize = "1000"

// maxBodyBytes bounds one response body. A Twilio page of 1000 records is a
// few MiB; anything past this is not an answer the provider can use.
const maxBodyBytes = 64 << 20

// readBody reads a response body up to maxBodyBytes and fails beyond it,
// instead of holding an unbounded body in memory.
func readBody(r io.Reader) ([]byte, error) {
	body, err := io.ReadAll(io.LimitReader(r, maxBodyBytes+1))
	if err != nil {
		return nil, fmt.Errorf("read response: %w", err)
	}
	if len(body) > maxBodyBytes {
		return nil, fmt.Errorf("response is larger than %d bytes", maxBodyBytes)
	}
	return body, nil
}

// maxPages stops a list walk that never ends, whatever the API returns.
const maxPages = 10000

// APIError is a non-2xx response from a Twilio API. Twilio answers errors with
// a JSON body carrying its own error code (20003 for a failed authentication,
// 20404 for an unknown resource).
type APIError struct {
	StatusCode int
	Code       int
	Message    string
	Path       string
	RetryAfter time.Duration
}

func (e *APIError) Error() string {
	if e.Message != "" {
		return fmt.Sprintf("twilio API %s: %d (code %d: %s)", e.Path, e.StatusCode, e.Code, e.Message)
	}
	return fmt.Sprintf("twilio API %s: %d", e.Path, e.StatusCode)
}

// IsNotFound reports whether err is a 404 response from the Twilio API.
func IsNotFound(err error) bool {
	var apiErr *APIError
	return errors.As(err, &apiErr) && apiErr.StatusCode == http.StatusNotFound
}

// Classify wraps a refused API call in the matching error kind (ADR 046) and
// returns any other error unchanged: 401 is Unauthenticated, 403 Forbidden,
// 429 TooManyRequests and 503 Unavailable.
func Classify(err error) error {
	var apiErr *APIError
	if !errors.As(err, &apiErr) {
		return err
	}
	switch {
	case apiErr.StatusCode == http.StatusUnauthorized:
		return llx.Unauthenticated(err)
	case apiErr.StatusCode == http.StatusForbidden:
		return llx.Forbidden(err)
	case apiErr.StatusCode == http.StatusTooManyRequests:
		if apiErr.RetryAfter > 0 {
			return llx.TooManyRequests(err, llx.WithRetryAfter(apiErr.RetryAfter))
		}
		return llx.TooManyRequests(err)
	case apiErr.StatusCode >= 500:
		return plugin.ClassifyHTTPStatus(err, apiErr.StatusCode, nil)
	}
	return err
}

// Classify is the package-level Classify with one refinement: Twilio answers
// with 401 (code 20003) both when the credentials are wrong and when a valid
// credential may not call the endpoint, as a Standard API key reading accounts
// or API keys. A 401 from a connection whose credentials have worked is
// Forbidden. When no request has succeeded yet, one cheap list call the
// scanned account always allows settles it.
func (c *TwilioConnection) Classify(err error) error {
	var apiErr *APIError
	if errors.As(err, &apiErr) && apiErr.StatusCode == http.StatusUnauthorized && c.credentialsWork() {
		return llx.Forbidden(err)
	}
	return Classify(err)
}

// credentialsWork reports whether the connection's credentials authenticate,
// probing once with a one-item list of the account's phone numbers when no
// request has succeeded yet.
func (c *TwilioConnection) credentialsWork() bool {
	if c.credentialsAccepted.Load() {
		return true
	}
	c.probeOnce.Do(func() {
		_, _ = c.do(context.Background(), c.hostURL(HostAPI)+c.AccountPath("/IncomingPhoneNumbers.json")+"?PageSize=1")
	})
	return c.credentialsAccepted.Load()
}

// hostURL returns the base URL of a Twilio product API, such as
// https://messaging.twilio.com.
func (c *TwilioConnection) hostURL(host string) string {
	if c.baseURL != "" {
		return c.baseURL
	}
	return "https://" + host + ".twilio.com"
}

// AccountPath returns a path under the scanned account in the 2010-04-01 API,
// for example AccountPath("/Keys.json").
func (c *TwilioConnection) AccountPath(suffix string) string {
	return "/2010-04-01/Accounts/" + url.PathEscape(c.accountSid) + suffix
}

// Get reads one object from a Twilio API and decodes it into out.
func (c *TwilioConnection) Get(ctx context.Context, host, path string, out any) error {
	body, err := c.do(ctx, c.hostURL(host)+path)
	if err != nil {
		return err
	}
	if err := json.Unmarshal(body, out); err != nil {
		return fmt.Errorf("twilio API %s: decode response: %w", path, err)
	}
	return nil
}

// allowedURL reports whether rawURL goes to a Twilio API host over HTTPS, or
// to the test server a test set. No other host receives the credentials.
func (c *TwilioConnection) allowedURL(rawURL string) bool {
	u, err := url.Parse(rawURL)
	if err != nil || u.User != nil {
		return false
	}
	if c.baseURL != "" {
		base, err := url.Parse(c.baseURL)
		return err == nil && u.Scheme == base.Scheme && u.Host == base.Host
	}
	host := strings.ToLower(u.Hostname())
	return u.Scheme == "https" && u.Port() == "" && strings.HasSuffix(host, ".twilio.com")
}

func (c *TwilioConnection) do(ctx context.Context, rawURL string) ([]byte, error) {
	if !c.allowedURL(rawURL) {
		return nil, fmt.Errorf("twilio API: refusing a request to %q, which is not a Twilio API host", rawURL)
	}
	req, err := http.NewRequestWithContext(withRetryBudget(ctx), http.MethodGet, rawURL, nil)
	if err != nil {
		return nil, err
	}
	req.SetBasicAuth(c.username, c.password)
	req.Header.Set("Accept", "application/json")

	path := req.URL.Path
	resp, err := c.client.Do(req)
	if err != nil {
		return nil, plugin.ClassifyTransport(fmt.Errorf("twilio API %s: %w", path, err))
	}
	defer resp.Body.Close()

	body, err := readBody(resp.Body)
	if err != nil {
		return nil, fmt.Errorf("twilio API %s: %w", path, err)
	}

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		apiErr := &APIError{StatusCode: resp.StatusCode, Path: path}
		var envelope struct {
			Code    int    `json:"code"`
			Message string `json:"message"`
		}
		if json.Unmarshal(body, &envelope) == nil {
			apiErr.Code = envelope.Code
			apiErr.Message = envelope.Message
		}
		apiErr.RetryAfter = retryAfter(resp.Header.Get("Retry-After"), time.Now())
		return nil, apiErr
	}
	c.credentialsAccepted.Store(true)
	return body, nil
}

// List reads every page of a Twilio list endpoint and returns the elements
// under key. It follows both pagination styles: the 2010-04-01 API returns a
// relative next_page_uri at the top level, the product APIs (messaging,
// verify, voice, accounts) an absolute meta.next_page_url.
func List[T any](ctx context.Context, c *TwilioConnection, host, path, key string) ([]T, error) {
	base := c.hostURL(host)
	u, err := url.Parse(base + path)
	if err != nil {
		return nil, err
	}
	q := u.Query()
	q.Set("PageSize", pageSize)
	u.RawQuery = q.Encode()
	next := u.String()

	results := []T{}
	seen := map[string]bool{}
	for page := 0; next != ""; page++ {
		if page >= maxPages {
			return nil, fmt.Errorf("twilio API %s: more than %d pages", path, maxPages)
		}
		if seen[next] {
			return nil, fmt.Errorf("twilio API %s: pagination returned a page it already returned", path)
		}
		seen[next] = true

		body, err := c.do(ctx, next)
		if err != nil {
			return nil, err
		}
		var envelope map[string]json.RawMessage
		if err := json.Unmarshal(body, &envelope); err != nil {
			return nil, fmt.Errorf("twilio API %s: decode response: %w", path, err)
		}
		var items []T
		if raw, ok := envelope[key]; ok {
			if err := json.Unmarshal(raw, &items); err != nil {
				return nil, fmt.Errorf("twilio API %s: decode %s: %w", path, key, err)
			}
		}
		results = append(results, items...)

		next, err = nextPage(envelope, base)
		if err != nil {
			return nil, fmt.Errorf("twilio API %s: %w", path, err)
		}
	}
	return results, nil
}

// nextPage returns the URL of the following page, or "" on the last one. An
// absolute meta.next_page_url keeps only its path and query, so the walk stays
// on the host it started on.
func nextPage(envelope map[string]json.RawMessage, base string) (string, error) {
	if raw, ok := envelope["next_page_uri"]; ok {
		var uri *string
		if err := json.Unmarshal(raw, &uri); err != nil {
			return "", fmt.Errorf("decode next_page_uri: %w", err)
		}
		if uri == nil || *uri == "" {
			return "", nil
		}
		// A relative URI must start with a slash: appended to the base, a
		// value like "@other.host/" would otherwise change the host.
		u, err := url.Parse(*uri)
		if err != nil || !strings.HasPrefix(*uri, "/") || u.Host != "" {
			return "", fmt.Errorf("unexpected next_page_uri %q", *uri)
		}
		return base + u.RequestURI(), nil
	}
	if raw, ok := envelope["meta"]; ok {
		var meta struct {
			NextPageURL *string `json:"next_page_url"`
		}
		if err := json.Unmarshal(raw, &meta); err != nil {
			return "", fmt.Errorf("decode meta: %w", err)
		}
		if meta.NextPageURL == nil || *meta.NextPageURL == "" {
			return "", nil
		}
		u, err := url.Parse(*meta.NextPageURL)
		if err != nil {
			return "", fmt.Errorf("parse next_page_url: %w", err)
		}
		return base + u.RequestURI(), nil
	}
	return "", nil
}
