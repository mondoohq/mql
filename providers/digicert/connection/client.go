// Copyright Mondoo, Inc. 2024, 2026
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
	"strconv"
	"strings"
	"time"

	"go.mondoo.com/mql/llx"
)

// APIError captures a non-2xx response from the CertCentral Services API.
type APIError struct {
	StatusCode int
	Code       string
	Message    string
	Path       string
	// RetryAfter is the wait the API asked for on a 429, or zero.
	RetryAfter time.Duration
}

func (e *APIError) Error() string {
	switch {
	case e.Code != "" && e.Message != "":
		return fmt.Sprintf("digicert API %s: %d %s (%s)", e.Path, e.StatusCode, e.Code, e.Message)
	case e.Code != "":
		return fmt.Sprintf("digicert API %s: %d %s", e.Path, e.StatusCode, e.Code)
	}
	return fmt.Sprintf("digicert API %s: %d", e.Path, e.StatusCode)
}

// invalidKeyCode is the error code CertCentral returns, with status 403, for
// an API key it does not know: a mistyped or revoked key, or a key of another
// instance.
const invalidKeyCode = "access_denied_invalid_key"

// IsInvalidKey reports whether err says that CertCentral does not know the
// API key.
func IsInvalidKey(err error) bool {
	var apiErr *APIError
	if !errors.As(err, &apiErr) {
		return false
	}
	return apiErr.StatusCode == http.StatusUnauthorized || strings.Contains(apiErr.Code, invalidKeyCode)
}

// IsForbidden reports whether err is a refusal for a key that CertCentral
// knows: the key's role does not include the read.
func IsForbidden(err error) bool {
	var apiErr *APIError
	if !errors.As(err, &apiErr) {
		return false
	}
	return apiErr.StatusCode == http.StatusForbidden && !IsInvalidKey(err)
}

// IsNotFound reports whether err is a 404 response.
func IsNotFound(err error) bool {
	var apiErr *APIError
	if !errors.As(err, &apiErr) {
		return false
	}
	return apiErr.StatusCode == http.StatusNotFound
}

// Classify wraps a refused API call in the matching error kind and returns
// any other error unchanged. An unknown key fails every later call the same
// way, so it is scoped to the asset.
func Classify(err error) error {
	var apiErr *APIError
	if !errors.As(err, &apiErr) {
		return err
	}
	switch {
	case IsInvalidKey(err):
		return llx.Unauthenticated(err, llx.WithScope(llx.ErrorScope_ERROR_SCOPE_ASSET, ""))
	case apiErr.StatusCode == http.StatusForbidden:
		return llx.Forbidden(err)
	case apiErr.StatusCode == http.StatusTooManyRequests:
		if apiErr.RetryAfter > 0 {
			return llx.TooManyRequests(err, llx.WithRetryAfter(apiErr.RetryAfter))
		}
		return llx.TooManyRequests(err)
	case apiErr.StatusCode >= 500:
		return llx.Unavailable(err)
	}
	return err
}

// Get performs a GET against the Services API and decodes the JSON body into
// out.
func (c *DigicertConnection) Get(ctx context.Context, path string, query url.Values, out any) error {
	body, err := c.do(ctx, path, query)
	if err != nil {
		return err
	}
	if out == nil {
		return nil
	}
	if err := json.Unmarshal(body, out); err != nil {
		return llx.MalformedData(fmt.Errorf("digicert API %s: decode response: %w", path, err))
	}
	return nil
}

func (c *DigicertConnection) do(ctx context.Context, path string, query url.Values) ([]byte, error) {
	u := c.baseURL + path
	if len(query) > 0 {
		u += "?" + query.Encode()
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("X-DC-DEVKEY", c.apiKey)
	req.Header.Set("Accept", "application/json")

	resp, err := c.client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("digicert API %s: %w", path, err)
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, fmt.Errorf("digicert API %s: read response: %w", path, err)
	}

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		apiErr := &APIError{StatusCode: resp.StatusCode, Path: path}
		var envelope struct {
			Errors []struct {
				Code    string `json:"code"`
				Message string `json:"message"`
			} `json:"errors"`
		}
		if json.Unmarshal(body, &envelope) == nil && len(envelope.Errors) > 0 {
			apiErr.Code = envelope.Errors[0].Code
			apiErr.Message = envelope.Errors[0].Message
		}
		if secs, err := strconv.Atoi(resp.Header.Get("Retry-After")); err == nil && secs > 0 {
			apiErr.RetryAfter = time.Duration(secs) * time.Second
		}
		return nil, apiErr
	}

	return body, nil
}

// pageSize is the number of records asked for per page. CertCentral's list
// endpoints return at most 1000.
const pageSize = 1000

// page mirrors the envelope CertCentral returns on its list endpoints.
type page struct {
	Total  int `json:"total"`
	Limit  int `json:"limit"`
	Offset int `json:"offset"`
}

// GetPaged follows CertCentral's offset pagination for a list endpoint and
// collects every element under the given JSON key. A list without records
// has no such key and returns an empty slice. An endpoint that does not
// paginate (no page envelope) returns its single page.
func GetPaged[T any](ctx context.Context, c *DigicertConnection, path string, query url.Values, key string) ([]T, error) {
	q := url.Values{}
	for k, v := range query {
		q[k] = v
	}
	q.Set("limit", strconv.Itoa(pageSize))

	results := []T{}
	offset := 0
	for {
		q.Set("offset", strconv.Itoa(offset))
		body, err := c.do(ctx, path, q)
		if err != nil {
			return nil, err
		}

		var raw map[string]json.RawMessage
		if err := json.Unmarshal(body, &raw); err != nil {
			return nil, llx.MalformedData(fmt.Errorf("digicert API %s: decode response: %w", path, err))
		}

		var items []T
		if data, ok := raw[key]; ok {
			if err := json.Unmarshal(data, &items); err != nil {
				return nil, llx.MalformedData(fmt.Errorf("digicert API %s: decode %s: %w", path, key, err))
			}
		}
		results = append(results, items...)

		data, ok := raw["page"]
		if !ok {
			return results, nil
		}
		var pg page
		if err := json.Unmarshal(data, &pg); err != nil {
			return nil, llx.MalformedData(fmt.Errorf("digicert API %s: decode page: %w", path, err))
		}
		// An empty page ends the walk even when the total says more: without
		// it a total that never comes true would loop forever.
		if len(items) == 0 || len(results) >= pg.Total {
			return results, nil
		}
		offset += len(items)
	}
}
