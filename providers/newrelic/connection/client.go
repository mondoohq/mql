// Copyright Mondoo, Inc. 2024, 2026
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
	"strconv"
	"strings"
	"time"

	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
)

// Client issues NerdGraph queries against one New Relic region.
type Client struct {
	httpClient *http.Client
	endpoint   string
	apiKey     string
	retry      retryPolicy
}

// maxResponseBytes bounds how much of one response body is read. A NerdGraph
// page is a few hundred records at most; anything near this size is a broken
// response, and reading it unbounded would let one answer exhaust memory.
const maxResponseBytes = 64 << 20

// retryPolicy decides how a query reacts to a transient answer. NerdGraph
// rate-limits per account and answers 429 with Retry-After, and its gateway
// answers 502, 503 and 504 during deploys. Every query this provider sends is
// a read, so repeating one is safe.
type retryPolicy struct {
	// unavailableRetries is how often a 502, 503 or 504 is retried.
	unavailableRetries int
	// rateLimitBudget caps the total time spent waiting on 429 answers for one
	// query. Once the next wait would exceed it, the 429 is returned.
	rateLimitBudget time.Duration
	// baseBackoff is the first wait; it doubles on every retry.
	baseBackoff time.Duration
	// sleep waits for d or until ctx is done. Tests replace it.
	sleep func(ctx context.Context, d time.Duration) error
}

func defaultRetryPolicy() retryPolicy {
	return retryPolicy{
		unavailableRetries: 2,
		rateLimitBudget:    60 * time.Second,
		baseBackoff:        time.Second,
		sleep:              sleepContext,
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

// parseRetryAfter reads a Retry-After header in either of its two forms,
// delta-seconds or an HTTP date. It returns 0 when the header is absent or
// unreadable.
func parseRetryAfter(header http.Header, now time.Time) time.Duration {
	if header == nil {
		return 0
	}
	raw := strings.TrimSpace(header.Get("Retry-After"))
	if raw == "" {
		return 0
	}
	if secs, err := strconv.Atoi(raw); err == nil {
		if secs <= 0 {
			return 0
		}
		return time.Duration(secs) * time.Second
	}
	if at, err := http.ParseTime(raw); err == nil {
		if d := at.Sub(now); d > 0 {
			return d
		}
	}
	return 0
}

// NewClient builds a NerdGraph client. The endpoint is a full GraphQL URL, so
// the region is resolved before the client is constructed rather than inside
// it.
func NewClient(httpClient *http.Client, endpoint, apiKey string) *Client {
	if httpClient == nil {
		httpClient = http.DefaultClient
	}
	return &Client{httpClient: httpClient, endpoint: endpoint, apiKey: apiKey, retry: defaultRetryPolicy()}
}

// Endpoint is the GraphQL URL the client talks to.
func (c *Client) Endpoint() string { return c.endpoint }

// graphQLRequest is the wire shape of a NerdGraph request.
type graphQLRequest struct {
	Query     string         `json:"query"`
	Variables map[string]any `json:"variables,omitempty"`
}

// graphQLResponse is the wire shape of a NerdGraph response. NerdGraph answers
// 200 even when the query failed, putting the failure in errors, so both halves
// have to be read.
type graphQLResponse struct {
	Data   json.RawMessage `json:"data"`
	Errors []GraphQLError  `json:"errors"`
}

// GraphQLError is one entry of a NerdGraph errors array.
type GraphQLError struct {
	Message    string                 `json:"message"`
	Path       []any                  `json:"path"`
	Extensions GraphQLErrorExtensions `json:"extensions"`
}

// GraphQLErrorExtensions carries the machine-readable classification of a
// GraphQL error. The errorClass is what the classifiers match on: the message
// is prose that New Relic is free to reword.
type GraphQLErrorExtensions struct {
	ErrorClass string `json:"errorClass"`
	Code       string `json:"code"`
}

// QueryError reports that NerdGraph answered with a GraphQL errors array.
type QueryError struct {
	Errors []GraphQLError
}

func (e *QueryError) Error() string {
	msgs := make([]string, 0, len(e.Errors))
	for _, err := range e.Errors {
		if err.Extensions.ErrorClass != "" {
			msgs = append(msgs, err.Extensions.ErrorClass+": "+err.Message)
			continue
		}
		msgs = append(msgs, err.Message)
	}
	if len(msgs) == 0 {
		return "the New Relic API reported an unspecified error"
	}
	return "the New Relic API reported: " + strings.Join(msgs, "; ")
}

// Classes lists the error classes NerdGraph attached to the failure.
func (e *QueryError) Classes() []string {
	out := make([]string, 0, len(e.Errors))
	for _, err := range e.Errors {
		out = append(out, err.Extensions.ErrorClass)
	}
	return out
}

// HTTPStatusError reports that the API answered with a non-200 status. The
// status is kept so classification never has to read the body text.
type HTTPStatusError struct {
	StatusCode int
	Body       string
}

func (e *HTTPStatusError) Error() string {
	body := strings.TrimSpace(e.Body)
	if len(body) > 512 {
		body = body[:512]
	}
	if body == "" {
		return fmt.Sprintf("the New Relic API answered with HTTP %d", e.StatusCode)
	}
	return fmt.Sprintf("the New Relic API answered with HTTP %d: %s", e.StatusCode, body)
}

// IsForbidden reports whether the API refused the request because the supplied
// key may not perform it.
//
// It matches only on definitive answers the server gave: the HTTP status, or
// the errorClass NerdGraph attached to a GraphQL error. A transport failure is
// deliberately not a match, because a dropped connection tells us nothing about
// what the key may read, and turning it into "not permitted" would let a
// network blip degrade a field to null and pass an audit on data nobody read.
func IsForbidden(err error) bool {
	if err == nil {
		return false
	}

	var statusErr *HTTPStatusError
	if errors.As(err, &statusErr) {
		return statusErr.StatusCode == http.StatusUnauthorized || statusErr.StatusCode == http.StatusForbidden
	}

	var queryErr *QueryError
	if errors.As(err, &queryErr) {
		for _, e := range queryErr.Errors {
			switch e.Extensions.ErrorClass {
			case "UNAUTHORIZED", "FORBIDDEN":
				return true
			}
		}
	}
	return false
}

// IsNotFound reports whether the API answered that the thing asked for does not
// exist. Like IsForbidden it matches only on the status or the errorClass, so a
// transport failure is never read as an absence.
func IsNotFound(err error) bool {
	if err == nil {
		return false
	}

	var statusErr *HTTPStatusError
	if errors.As(err, &statusErr) {
		return statusErr.StatusCode == http.StatusNotFound
	}

	var queryErr *QueryError
	if errors.As(err, &queryErr) {
		for _, e := range queryErr.Errors {
			if e.Extensions.ErrorClass == "NOT_FOUND" {
				return true
			}
		}
	}
	return false
}

// classify wraps an answer the API gave in the ADR 046 error kind it states.
// Only definitive answers are classified: the HTTP status, or the errorClass
// NerdGraph attached. Anything else is returned as is, because a wrong kind is
// worse than none. The original error stays reachable through errors.As, so
// IsForbidden and IsNotFound keep working on a classified error.
//
// HTTP 401 means the key itself was rejected. A GraphQL UNAUTHORIZED or
// FORBIDDEN errorClass arrives on a 200 for one field the key may not read
// while the rest of the query succeeds, so it is a refusal, not a bad key.
func classify(err error, header http.Header) error {
	var statusErr *HTTPStatusError
	if errors.As(err, &statusErr) {
		switch {
		case statusErr.StatusCode == http.StatusUnauthorized:
			return llx.Unauthenticated(err)
		case statusErr.StatusCode == http.StatusForbidden:
			return llx.Forbidden(err)
		case statusErr.StatusCode == http.StatusTooManyRequests:
			var opts []llx.ErrorOption
			if wait := parseRetryAfter(header, time.Now()); wait > 0 {
				opts = append(opts, llx.WithRetryAfter(wait))
			}
			return llx.TooManyRequests(err, opts...)
		case statusErr.StatusCode >= 500:
			return plugin.ClassifyHTTPStatus(err, statusErr.StatusCode, header)
		}
		return err
	}
	if IsForbidden(err) {
		return llx.Forbidden(err)
	}
	if IsNotFound(err) {
		return llx.NotFound(err)
	}
	return err
}

// Query runs one NerdGraph query and decodes the data half of the response into
// out.
//
// A GraphQL errors array fails the call even when data came back alongside it.
// NerdGraph routinely answers with both, and taking the partial data would
// report a truncated list as a complete one.
//
// A 429 is retried after the wait Retry-After names (or an exponential backoff
// when it names none) until the waits would exceed the rate-limit budget, and a
// 502, 503 or 504 is retried a bounded number of times. Every query is a read,
// so a repeat cannot change anything on the account.
func (c *Client) Query(ctx context.Context, query string, vars map[string]any, out any) error {
	body, err := json.Marshal(graphQLRequest{Query: query, Variables: vars})
	if err != nil {
		return err
	}

	var (
		rateLimitWaited time.Duration
		unavailable     int
		attempt         int
	)
	for {
		status, header, payload, err := c.do(ctx, body)
		if err != nil {
			return err
		}

		if status == http.StatusOK {
			return decodeResponse(payload, out)
		}

		statusErr := classify(&HTTPStatusError{StatusCode: status, Body: string(payload)}, header)
		var wait time.Duration
		switch status {
		case http.StatusTooManyRequests:
			wait = parseRetryAfter(header, time.Now())
			if wait <= 0 {
				wait = c.retry.backoff(attempt)
			}
			if rateLimitWaited+wait > c.retry.rateLimitBudget {
				return statusErr
			}
			rateLimitWaited += wait
		case http.StatusBadGateway, http.StatusServiceUnavailable, http.StatusGatewayTimeout:
			if unavailable >= c.retry.unavailableRetries {
				return statusErr
			}
			unavailable++
			wait = c.retry.backoff(attempt)
		default:
			return statusErr
		}

		if err := c.retry.sleep(ctx, wait); err != nil {
			return statusErr
		}
		attempt++
	}
}

func (p retryPolicy) backoff(attempt int) time.Duration {
	if attempt > 6 {
		attempt = 6
	}
	return p.baseBackoff << attempt
}

// do sends one request and reads at most maxResponseBytes of the answer.
func (c *Client) do(ctx context.Context, body []byte) (int, http.Header, []byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.endpoint, bytes.NewReader(body))
	if err != nil {
		return 0, nil, nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("API-Key", c.apiKey)

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return 0, nil, nil, err
	}
	defer resp.Body.Close()

	payload, err := io.ReadAll(io.LimitReader(resp.Body, maxResponseBytes+1))
	if err != nil {
		return 0, nil, nil, err
	}
	if len(payload) > maxResponseBytes {
		return 0, nil, nil, llx.MalformedData(fmt.Errorf("the New Relic API response exceeded %d bytes", maxResponseBytes))
	}
	return resp.StatusCode, resp.Header, payload, nil
}

func decodeResponse(payload []byte, out any) error {
	var parsed graphQLResponse
	if err := json.Unmarshal(payload, &parsed); err != nil {
		return llx.MalformedData(fmt.Errorf("could not decode the New Relic API response: %w", err))
	}
	if len(parsed.Errors) > 0 {
		return classify(&QueryError{Errors: parsed.Errors}, nil)
	}
	if len(parsed.Data) == 0 {
		return errors.New("the New Relic API returned no data and no error")
	}
	if out == nil {
		return nil
	}
	return json.Unmarshal(parsed.Data, out)
}
