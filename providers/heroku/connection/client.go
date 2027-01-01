// Copyright Mondoo, Inc. 2024, 2027
// SPDX-License-Identifier: BUSL-1.1

package connection

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"time"

	heroku "github.com/heroku/heroku-go/v6"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
)

// OAuth scopes a call needs. An API key carries every scope; an OAuth token
// may carry only some. Account information (GET /account and its features)
// needs identity: read and read-protected both exclude it
// (devcenter.heroku.com/articles/oauth, Scopes).
const (
	ScopeRead          = "read"
	ScopeReadProtected = "read-protected"
	ScopeIdentity      = "identity"
	ScopeGlobal        = "global"
)

// maxPages bounds how many pages one list call follows, so a server that keeps
// handing out a Next-Range cannot loop the client forever. At the page size of
// ListRange (1,000 records) this is 1,000,000 records.
const maxPages = 1000

// maxPageBytes bounds how much of one response body is read.
const maxPageBytes = 64 << 20

// ListRange asks a list endpoint for its largest page, 1,000 records instead
// of the default 200, so a long list takes a fifth of the requests.
func ListRange() *heroku.ListRange {
	return &heroku.ListRange{Field: "id", Max: 1000}
}

// rangeTransport follows the Heroku API's range pagination. A list response
// that is cut short comes back as 206 Partial Content with a Next-Range
// header; the transport requests every following page with that header and
// hands the SDK one 200 response holding all records. The SDK itself reads
// only the first page.
//
// next is the SDK's heroku.Transport, which turns any answer that is not 2xx
// into a heroku.Error carrying the status. A page that fails (429, 5xx) fails
// the whole list with that error, so Classify sees the status.
type rangeTransport struct {
	next http.RoundTripper
}

func (t *rangeTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	resp, err := t.next.RoundTrip(req)
	// An endpoint that does not sort by the field ListRange names refuses the
	// Range header. Ask again without it and take the default page size.
	if err != nil && req.Method == http.MethodGet && strings.Contains(req.Header.Get("Range"), "max=") {
		if code := StatusCode(err); code == http.StatusBadRequest || code == http.StatusRequestedRangeNotSatisfiable {
			retry := req.Clone(req.Context())
			retry.Header.Del("Range")
			req = retry
			resp, err = t.next.RoundTrip(req)
		}
	}
	if err != nil || req.Method != http.MethodGet || resp.StatusCode != http.StatusPartialContent {
		return resp, err
	}

	// The records are concatenated as they arrive, without decoding and
	// re-encoding each one.
	var body bytes.Buffer
	body.WriteByte('[')
	count := 0
	seen := map[string]bool{}
	for page := 0; ; page++ {
		var records []json.RawMessage
		err := json.NewDecoder(io.LimitReader(resp.Body, maxPageBytes)).Decode(&records)
		resp.Body.Close()
		if err != nil {
			return nil, llx.MalformedData(fmt.Errorf("heroku: decode page %d of %s: %w", page+1, req.URL.Path, err))
		}
		for _, r := range records {
			if count > 0 {
				body.WriteByte(',')
			}
			body.Write(r)
			count++
		}

		nextRange := resp.Header.Get("Next-Range")
		if resp.StatusCode != http.StatusPartialContent || nextRange == "" {
			break
		}
		if seen[nextRange] {
			return nil, fmt.Errorf("heroku: %s returned the same Next-Range twice (%q)", req.URL.Path, nextRange)
		}
		if page+1 >= maxPages {
			return nil, fmt.Errorf("heroku: %s has more than %d pages", req.URL.Path, maxPages)
		}
		seen[nextRange] = true

		nextReq := req.Clone(req.Context())
		nextReq.Header.Set("Range", nextRange)
		resp, err = t.next.RoundTrip(nextReq)
		if err != nil {
			// A failed later page fails the whole list with that page's
			// error; the records read so far are dropped.
			return nil, err
		}
	}
	body.WriteByte(']')

	resp.StatusCode = http.StatusOK
	resp.Status = "200 OK"
	resp.Header.Del("Next-Range")
	resp.Header.Del("Content-Range")
	resp.ContentLength = int64(body.Len())
	resp.Body = io.NopCloser(&body)
	return resp, nil
}

// drainAndClose reads what is left of a response body, up to a bound, so the
// connection can be reused, and closes it.
func drainAndClose(resp *http.Response) {
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 1<<20))
	resp.Body.Close()
}

// Retry budget of retryTransport.
const (
	// maxRateLimitRetries is how often a request answered 429 is sent again.
	maxRateLimitRetries = 3
	// maxServerRetries is how often a request answered 502, 503 or 504, or
	// one that failed in transit, is sent again.
	maxServerRetries = 2
	// maxRetryWait caps one wait, including a server's Retry-After.
	maxRetryWait = 20 * time.Second
	// maxTotalRetryWait caps the waits of one request. A retry that would go
	// past it is not made; the last answer is returned instead.
	maxTotalRetryWait = 60 * time.Second
	// attemptTimeout bounds one attempt, body included.
	attemptTimeout = 60 * time.Second
)

// retryTransport sends a read again when the API answers 429 Too Many
// Requests or 502/503/504, with capped exponential backoff. A Retry-After
// header is honoured up to maxRetryWait. Once the budget is spent the last
// answer is returned, so it is classified like any other. Each attempt has
// its own timeout, so a long list walk is not cut short by a deadline meant
// for one request. It sits under the SDK's heroku.Transport, which sees the
// final answer.
type retryTransport struct {
	next        http.RoundTripper
	baseBackoff time.Duration
	timeout     time.Duration
	sleep       func(ctx context.Context, d time.Duration) error
}

// retryBaseBackoff is the first wait of retryTransport. Tests shorten it.
var retryBaseBackoff = 2 * time.Second

func newRetryTransport(next http.RoundTripper) *retryTransport {
	return &retryTransport{next: next, baseBackoff: retryBaseBackoff, timeout: attemptTimeout, sleep: sleepCtx}
}

func sleepCtx(ctx context.Context, d time.Duration) error {
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}

func (t *retryTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	// Only reads are sent again.
	idempotent := (req.Method == http.MethodGet || req.Method == http.MethodHead) && req.Body == nil
	rateLimited, serverErrors := 0, 0
	var waited time.Duration
	for {
		resp, err := t.attempt(req)
		if !idempotent {
			return resp, err
		}
		var wait time.Duration
		switch {
		case err != nil:
			if req.Context().Err() != nil || serverErrors >= maxServerRetries {
				return nil, err
			}
			serverErrors++
			wait = backoff(t.baseBackoff, serverErrors)
		case resp.StatusCode == http.StatusTooManyRequests && rateLimited < maxRateLimitRetries:
			rateLimited++
			wait = retryAfter(resp.Header, backoff(t.baseBackoff, rateLimited))
		case (resp.StatusCode == http.StatusBadGateway || resp.StatusCode == http.StatusServiceUnavailable ||
			resp.StatusCode == http.StatusGatewayTimeout) && serverErrors < maxServerRetries:
			serverErrors++
			wait = retryAfter(resp.Header, backoff(t.baseBackoff, serverErrors))
		default:
			return withJSONError(resp), nil
		}
		if waited+wait > maxTotalRetryWait {
			if resp != nil {
				resp = withJSONError(resp)
			}
			return resp, err
		}
		if resp != nil {
			drainAndClose(resp)
		}
		if serr := t.sleep(req.Context(), wait); serr != nil {
			return nil, serr
		}
		waited += wait
	}
}

// attempt sends the request once, under its own timeout. The timeout stays
// armed until the body is closed.
func (t *retryTransport) attempt(req *http.Request) (*http.Response, error) {
	if t.timeout <= 0 {
		return t.next.RoundTrip(req)
	}
	ctx, cancel := context.WithTimeout(req.Context(), t.timeout)
	resp, err := t.next.RoundTrip(req.Clone(ctx))
	if err != nil {
		cancel()
		return nil, err
	}
	resp.Body = &cancelOnClose{ReadCloser: resp.Body, cancel: cancel}
	return resp, nil
}

// withJSONError gives a failed answer whose body is not JSON (an HTML page
// from a proxy or the router) a Heroku error body, so the SDK builds a
// heroku.Error that carries the status instead of a plain error without one.
func withJSONError(resp *http.Response) *http.Response {
	if resp.StatusCode < 400 || strings.Contains(resp.Header.Get("Content-Type"), "json") {
		return resp
	}
	drainAndClose(resp)
	body, _ := json.Marshal(map[string]string{
		"id":      "http_" + strconv.Itoa(resp.StatusCode),
		"message": http.StatusText(resp.StatusCode),
	})
	resp.Header.Set("Content-Type", "application/json")
	resp.ContentLength = int64(len(body))
	resp.Body = io.NopCloser(bytes.NewReader(body))
	return resp
}

type cancelOnClose struct {
	io.ReadCloser
	cancel context.CancelFunc
}

func (c *cancelOnClose) Close() error {
	err := c.ReadCloser.Close()
	c.cancel()
	return err
}

// backoff returns base, 2*base, 4*base, ... for retry n (from 1), capped at
// maxRetryWait.
func backoff(base time.Duration, n int) time.Duration {
	d := base << (n - 1)
	if d <= 0 || d > maxRetryWait {
		return maxRetryWait
	}
	return d
}

// retryAfter returns the wait a Retry-After header asks for, in seconds or as
// an HTTP date, capped at maxRetryWait. Without a usable header it returns
// fallback.
func retryAfter(h http.Header, fallback time.Duration) time.Duration {
	v := strings.TrimSpace(h.Get("Retry-After"))
	if v == "" {
		return fallback
	}
	var d time.Duration
	if secs, err := strconv.Atoi(v); err == nil {
		d = time.Duration(secs) * time.Second
	} else if at, err := http.ParseTime(v); err == nil {
		d = time.Until(at)
	} else {
		return fallback
	}
	if d < 0 {
		d = 0
	}
	if d > maxRetryWait {
		d = maxRetryWait
	}
	return d
}

// StatusCode returns the HTTP status the Heroku API answered a failed call
// with, or 0 when the call never got an answer.
func StatusCode(err error) int {
	var herr heroku.Error
	if errors.As(err, &herr) {
		return herr.StatusCode
	}
	var herrPtr *heroku.Error
	if errors.As(err, &herrPtr) && herrPtr != nil {
		return herrPtr.StatusCode
	}
	return 0
}

// IsNotFound reports whether the API answered 404.
func IsNotFound(err error) bool {
	return StatusCode(err) == http.StatusNotFound
}

// Classify turns a failed API call into an error kind (ADR 046) from the HTTP
// status the API answered with. scopes names the OAuth scopes the call needs.
// A call that never got an answer (DNS, connection refused, timeout) stays
// unclassified, since a transport failure is not a refusal. A 404 stays
// unclassified too: the caller knows whether it means "nothing there".
func Classify(err error, scopes ...string) error {
	if err == nil {
		return nil
	}
	if llx.KindOf(err) != llx.ErrorKind_ERROR_KIND_UNSPECIFIED {
		return err
	}
	switch code := StatusCode(err); {
	case code == http.StatusUnauthorized:
		// The API key is rejected, so every other call on this asset fails the
		// same way.
		return llx.Unauthenticated(err, llx.WithScope(llx.ErrorScope_ERROR_SCOPE_ASSET, ""))
	case code == http.StatusForbidden:
		var opts []llx.ErrorOption
		if len(scopes) != 0 {
			opts = append(opts, llx.WithPermissions(scopes...))
		}
		return llx.Forbidden(err, opts...)
	case code == http.StatusTooManyRequests:
		return llx.TooManyRequests(err)
	case code >= 500:
		return plugin.ClassifyHTTPStatus(err, code, nil)
	default:
		return err
	}
}

// ConfigVarNames holds the names of an app's config vars. It decodes the
// `GET /apps/{app}/config-vars` response, a JSON object of name to value, and
// keeps only the names: each value is read past without being stored, so no
// config var value outlives the decoder.
type ConfigVarNames []string

func (c *ConfigVarNames) UnmarshalJSON(b []byte) error {
	dec := json.NewDecoder(bytes.NewReader(b))
	tok, err := dec.Token()
	if err != nil {
		return err
	}
	if tok == nil {
		*c = nil
		return nil
	}
	if d, ok := tok.(json.Delim); !ok || d != '{' {
		return fmt.Errorf("config vars: expected a JSON object, got %v", tok)
	}
	names := []string{}
	for dec.More() {
		keyTok, err := dec.Token()
		if err != nil {
			return err
		}
		key, ok := keyTok.(string)
		if !ok {
			return fmt.Errorf("config vars: expected a name, got %v", keyTok)
		}
		names = append(names, key)
		if err := skipValue(dec); err != nil {
			return err
		}
	}
	if _, err := dec.Token(); err != nil {
		return err
	}
	sort.Strings(names)
	*c = names
	return nil
}

// skipValue reads past one JSON value, nested or not, without keeping it.
func skipValue(dec *json.Decoder) error {
	depth := 0
	for {
		tok, err := dec.Token()
		if err != nil {
			return err
		}
		if d, ok := tok.(json.Delim); ok {
			switch d {
			case '{', '[':
				depth++
			case '}', ']':
				depth--
			}
		}
		if depth == 0 {
			return nil
		}
	}
}
