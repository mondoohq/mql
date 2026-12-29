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
	"time"

	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
)

// APIError captures a non-2xx response from the Supabase Management API.
type APIError struct {
	StatusCode int
	Message    string
	Path       string
	RetryAfter time.Duration
}

func (e *APIError) Error() string {
	if e.Message != "" {
		return fmt.Sprintf("supabase API %s: %d (%s)", e.Path, e.StatusCode, e.Message)
	}
	return fmt.Sprintf("supabase API %s: %d", e.Path, e.StatusCode)
}

// IsAuthError reports whether err is a 401 or 403 response. Use Classify to
// tell the two apart: it maps 401 to Unauthenticated and 403 to Forbidden
// (ADR 046). This helper only answers the coarser "is it an auth refusal".
func IsAuthError(err error) bool {
	if apiErr, ok := errors.AsType[*APIError](err); ok {
		return apiErr.StatusCode == http.StatusUnauthorized || apiErr.StatusCode == http.StatusForbidden
	}
	return false
}

// IsNotFound reports whether err is a 404 response.
func IsNotFound(err error) bool {
	if apiErr, ok := errors.AsType[*APIError](err); ok {
		return apiErr.StatusCode == http.StatusNotFound
	}
	return false
}

// Classify wraps an API error in the error kind the status code states, so a
// refusal reaches the caller as a refusal rather than as a null. Transport
// errors and anything else are returned unchanged.
func Classify(err error) error {
	apiErr, ok := errors.AsType[*APIError](err)
	if !ok {
		return err
	}
	switch {
	case apiErr.StatusCode == http.StatusUnauthorized:
		return llx.Unauthenticated(err)
	case apiErr.StatusCode == http.StatusForbidden:
		return llx.Forbidden(err)
	case apiErr.StatusCode == http.StatusTooManyRequests:
		return llx.TooManyRequests(err, llx.WithRetryAfter(apiErr.RetryAfter))
	case apiErr.StatusCode >= 500:
		return plugin.ClassifyHTTPStatus(err, apiErr.StatusCode, nil)
	}
	return err
}

// maxRetries bounds how often a rate-limited request is retried.
const maxRetries = 3

// maxRetryWait caps the wait the API may ask for between retries.
const maxRetryWait = 30 * time.Second

// Get performs a GET against the Management API and decodes the JSON body
// into out.
func (c *SupabaseConnection) Get(ctx context.Context, path string, query url.Values, out any) error {
	body, err := c.do(ctx, http.MethodGet, path, query, nil)
	if err != nil {
		return err
	}
	return decode(path, body, out)
}

// Post performs a POST without a body against the Management API and decodes
// the JSON response into out. It is only used for endpoints that read over
// POST, such as the network bans list.
func (c *SupabaseConnection) Post(ctx context.Context, path string, out any) error {
	body, err := c.do(ctx, http.MethodPost, path, nil, nil)
	if err != nil {
		return err
	}
	return decode(path, body, out)
}

// readOnlyQueryRequest is the body of the read-only query endpoint.
type readOnlyQueryRequest struct {
	Query string `json:"query"`
	// Keep the role's statement timeout in force, so a slow catalog query is
	// cut off rather than holding a connection.
	DisableStatementTimeout bool `json:"disable_statement_timeout"`
}

// ReadOnlyQuery runs a SQL statement through the read-only query endpoint,
// which executes it as the project's read-only database user, and decodes the
// returned rows into out. Callers only pass catalog queries.
func (c *SupabaseConnection) ReadOnlyQuery(ctx context.Context, projectRef string, sql string, out any) error {
	path := "/v1/projects/" + url.PathEscape(projectRef) + "/database/query/read-only"
	payload, err := json.Marshal(readOnlyQueryRequest{Query: sql})
	if err != nil {
		return err
	}
	body, err := c.do(ctx, http.MethodPost, path, nil, payload)
	if err != nil {
		return err
	}
	return decode(path, body, out)
}

func decode(path string, body []byte, out any) error {
	if out == nil {
		return nil
	}
	if err := json.Unmarshal(body, out); err != nil {
		return llx.MalformedData(fmt.Errorf("supabase API %s: decode response: %w", path, err))
	}
	return nil
}

func (c *SupabaseConnection) do(ctx context.Context, method, path string, query url.Values, payload []byte) ([]byte, error) {
	u := c.baseURL + path
	if len(query) > 0 {
		u += "?" + query.Encode()
	}

	for attempt := 0; ; attempt++ {
		body, err := c.doOnce(ctx, method, u, path, payload)
		apiErr, ok := errors.AsType[*APIError](err)
		if !ok || apiErr.StatusCode != http.StatusTooManyRequests || attempt >= maxRetries {
			return body, err
		}

		wait := apiErr.RetryAfter
		if wait <= 0 {
			wait = time.Duration(attempt+1) * 2 * time.Second
		}
		wait = min(wait, maxRetryWait)
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(wait):
		}
	}
}

func (c *SupabaseConnection) doOnce(ctx context.Context, method, u, path string, payload []byte) ([]byte, error) {
	var reqBody io.Reader
	if payload != nil {
		reqBody = bytes.NewReader(payload)
	}
	req, err := http.NewRequestWithContext(ctx, method, u, reqBody)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+c.token)
	req.Header.Set("Accept", "application/json")
	if payload != nil {
		req.Header.Set("Content-Type", "application/json")
	}

	resp, err := c.client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("supabase API %s: %w", path, err)
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, fmt.Errorf("supabase API %s: read response: %w", path, err)
	}

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		apiErr := &APIError{StatusCode: resp.StatusCode, Path: path}
		var envelope struct {
			Message string `json:"message"`
		}
		if json.Unmarshal(body, &envelope) == nil {
			apiErr.Message = envelope.Message
		}
		if s := resp.Header.Get("Retry-After"); s != "" {
			if secs, err := strconv.Atoi(s); err == nil && secs > 0 {
				apiErr.RetryAfter = time.Duration(secs) * time.Second
			}
		}
		return nil, apiErr
	}

	return body, nil
}
