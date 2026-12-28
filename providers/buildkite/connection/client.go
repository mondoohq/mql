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
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/buildkite/go-buildkite/v4"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
)

// pageSize is the page size requested from list endpoints. 100 is the REST
// API maximum.
const pageSize = 100

// maxResponseBytes bounds one GraphQL answer held in memory. A page of 100
// nodes is a few hundred KiB at most.
const maxResponseBytes = 64 << 20

// maxPages bounds a paginated walk so a server that keeps answering with the
// same next page cannot loop forever.
const maxPages = 10000

// OrgPath returns the REST path of the given segments below the scanned
// organization, each segment escaped.
func (c *BuildkiteConnection) OrgPath(segments ...string) string {
	parts := []string{"v2", "organizations", url.PathEscape(c.org)}
	for _, s := range segments {
		parts = append(parts, url.PathEscape(s))
	}
	return strings.Join(parts, "/")
}

// AnalyticsOrgPath returns the Test Engine REST path of the given segments
// below the scanned organization.
func (c *BuildkiteConnection) AnalyticsOrgPath(segments ...string) string {
	parts := []string{"v2", "analytics", "organizations", url.PathEscape(c.org)}
	for _, s := range segments {
		parts = append(parts, url.PathEscape(s))
	}
	return strings.Join(parts, "/")
}

// Get reads one REST resource at path into out.
func (c *BuildkiteConnection) Get(ctx context.Context, path string, out any) error {
	req, err := c.rest.NewRequest(ctx, http.MethodGet, path, nil)
	if err != nil {
		return err
	}
	_, err = c.rest.Do(req, out)
	return err
}

// GetPaged walks every page of a REST list endpoint and returns all records.
// Pages follow the Link header the API returns.
func GetPaged[T any](ctx context.Context, c *BuildkiteConnection, path string) ([]T, error) {
	var all []T
	page := 1
	for range maxPages {
		q := url.Values{}
		q.Set("per_page", strconv.Itoa(pageSize))
		q.Set("page", strconv.Itoa(page))
		req, err := c.rest.NewRequest(ctx, http.MethodGet, path+"?"+q.Encode(), nil)
		if err != nil {
			return nil, err
		}
		var batch []T
		resp, err := c.rest.Do(req, &batch)
		if err != nil {
			return nil, err
		}
		all = append(all, batch...)
		if resp == nil || resp.NextPage <= page {
			return all, nil
		}
		page = resp.NextPage
	}
	return nil, fmt.Errorf("buildkite API %s: more than %d pages", path, maxPages)
}

// GraphQLError is one entry of the errors array of a GraphQL response.
type GraphQLError struct {
	Message string   `json:"message"`
	Type    string   `json:"type"`
	Path    []any    `json:"path"`
	Locs    []any    `json:"locations"`
	Ext     struct{} `json:"extensions"`
}

// GraphQLErrors is the errors array of a GraphQL response that carried no
// usable data.
type GraphQLErrors []GraphQLError

func (e GraphQLErrors) Error() string {
	msgs := make([]string, 0, len(e))
	for _, x := range e {
		msgs = append(msgs, x.Message)
	}
	return "buildkite GraphQL: " + strings.Join(msgs, "; ")
}

// kind classifies the errors of a GraphQL answer. Buildkite answers a
// refusal over GraphQL with HTTP 200 and an errors array, so the status code
// says nothing; the error type, and failing that the message, does. Every
// entry must agree on a refusal: an answer that mixes a refusal with another
// error stays unclassified.
func (e GraphQLErrors) kind() llx.ErrorKind {
	kind := llx.ErrorKind_ERROR_KIND_UNSPECIFIED
	for i, x := range e {
		k := x.kind()
		if k == llx.ErrorKind_ERROR_KIND_UNSPECIFIED || (i > 0 && k != kind) {
			return llx.ErrorKind_ERROR_KIND_UNSPECIFIED
		}
		kind = k
	}
	return kind
}

func (x GraphQLError) kind() llx.ErrorKind {
	switch strings.ToUpper(strings.TrimSpace(x.Type)) {
	case "FORBIDDEN", "PERMISSION_DENIED", "UNAUTHORIZED_ACCESS":
		return llx.ErrorKind_ERROR_KIND_FORBIDDEN
	case "UNAUTHENTICATED", "UNAUTHORIZED":
		return llx.ErrorKind_ERROR_KIND_UNAUTHENTICATED
	case "NOT_FOUND":
		return llx.ErrorKind_ERROR_KIND_NOT_FOUND
	}
	msg := strings.ToLower(x.Message)
	switch {
	case strings.Contains(msg, "not authorized"),
		strings.Contains(msg, "not authorised"),
		strings.Contains(msg, "don't have permission"),
		strings.Contains(msg, "do not have permission"),
		strings.Contains(msg, "does not have permission"),
		strings.Contains(msg, "forbidden"),
		strings.Contains(msg, "access denied"),
		strings.Contains(msg, "does not have the graphql scope"),
		strings.Contains(msg, "doesn't have access"),
		strings.Contains(msg, "does not have access"):
		return llx.ErrorKind_ERROR_KIND_FORBIDDEN
	}
	return llx.ErrorKind_ERROR_KIND_UNSPECIFIED
}

// HTTPError is a non-2xx answer from the GraphQL endpoint.
type HTTPError struct {
	StatusCode int
	Body       string
	// RetryAfter is the Retry-After header of a 429 answer, in seconds.
	RetryAfter time.Duration
}

func (e *HTTPError) Error() string {
	return fmt.Sprintf("buildkite GraphQL: HTTP %d: %s", e.StatusCode, e.Body)
}

// GraphQL runs a query and decodes its data member into out. A response that
// carries errors fails the call, since a partial answer would read as a
// confident value for the fields the errors left empty.
func (c *BuildkiteConnection) GraphQL(ctx context.Context, query string, vars map[string]any, out any) error {
	body, err := json.Marshal(map[string]any{"query": query, "variables": vars})
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.graphqlURL, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+c.token)
	req.Header.Set("Content-Type", "application/json")
	resp, err := c.httpClient.Do(req)
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxResponseBytes+1))
	if err != nil {
		return err
	}
	if len(raw) > maxResponseBytes {
		return fmt.Errorf("buildkite GraphQL: response larger than %d bytes", maxResponseBytes)
	}
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		msg := string(raw)
		if len(msg) > 512 {
			msg = msg[:512]
		}
		return &HTTPError{StatusCode: resp.StatusCode, Body: msg, RetryAfter: retryAfter(resp.Header)}
	}
	var envelope struct {
		Data   json.RawMessage `json:"data"`
		Errors GraphQLErrors   `json:"errors"`
	}
	if err := json.Unmarshal(raw, &envelope); err != nil {
		return llx.MalformedData(fmt.Errorf("buildkite GraphQL: decode response: %w", err))
	}
	if len(envelope.Errors) > 0 {
		return envelope.Errors
	}
	if len(envelope.Data) == 0 || string(envelope.Data) == "null" {
		return errors.New("buildkite GraphQL: response carried no data")
	}
	return json.Unmarshal(envelope.Data, out)
}

// statusCode returns the HTTP status of a failed REST or GraphQL call, or 0
// when err is not an API answer (a transport error, for example).
func statusCode(err error) int {
	var restErr *buildkite.ErrorResponse
	if errors.As(err, &restErr) && restErr.Response != nil {
		return restErr.Response.StatusCode
	}
	var httpErr *HTTPError
	if errors.As(err, &httpErr) {
		return httpErr.StatusCode
	}
	var rateErr *RateLimitError
	if errors.As(err, &rateErr) {
		return http.StatusTooManyRequests
	}
	return 0
}

// retryAfter reads a Retry-After header given in seconds. Zero means the
// header is absent or not a number of seconds.
func retryAfter(h http.Header) time.Duration {
	secs, err := strconv.Atoi(strings.TrimSpace(h.Get("Retry-After")))
	if err != nil || secs <= 0 {
		return 0
	}
	return time.Duration(secs) * time.Second
}

// retryAfterOf returns the Retry-After of a failed REST or GraphQL call.
func retryAfterOf(err error) time.Duration {
	var restErr *buildkite.ErrorResponse
	if errors.As(err, &restErr) && restErr.Response != nil {
		return retryAfter(restErr.Response.Header)
	}
	var httpErr *HTTPError
	if errors.As(err, &httpErr) {
		return httpErr.RetryAfter
	}
	var rateErr *RateLimitError
	if errors.As(err, &rateErr) {
		return rateErr.RetryAfter
	}
	return 0
}

// IsNotFound reports whether err is a 404 answer.
func IsNotFound(err error) bool {
	return statusCode(err) == http.StatusNotFound
}

// Classify wraps a refused API call in the matching error kind and returns any
// other error unchanged: 401 is Unauthenticated, 403 Forbidden, 429
// TooManyRequests and 503 Unavailable. A GraphQL answer that carries a refusal
// in its errors array is classified by GraphQLErrors.kind. scope names the API
// access token scope the call needs, when known.
func Classify(err error, scope string) error {
	if err == nil {
		return nil
	}
	var opts []llx.ErrorOption
	if scope != "" {
		opts = append(opts, llx.WithPermissions(scope))
	}
	switch code := statusCode(err); {
	case code == http.StatusUnauthorized:
		return llx.Unauthenticated(err)
	case code == http.StatusForbidden:
		return llx.Forbidden(err, opts...)
	case code == http.StatusTooManyRequests:
		if d := retryAfterOf(err); d > 0 {
			return llx.TooManyRequests(err, llx.WithRetryAfter(d))
		}
		return llx.TooManyRequests(err)
	case code >= 500 && code <= 599:
		return plugin.ClassifyHTTPStatus(err, code, nil)
	}
	var gqlErrs GraphQLErrors
	if errors.As(err, &gqlErrs) {
		switch gqlErrs.kind() {
		case llx.ErrorKind_ERROR_KIND_FORBIDDEN:
			return llx.Forbidden(err, opts...)
		case llx.ErrorKind_ERROR_KIND_UNAUTHENTICATED:
			return llx.Unauthenticated(err)
		case llx.ErrorKind_ERROR_KIND_NOT_FOUND:
			return llx.NotFound(err)
		}
	}
	return err
}
