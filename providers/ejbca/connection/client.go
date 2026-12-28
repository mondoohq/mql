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

// APIError captures a non-2xx response from the EJBCA REST API.
type APIError struct {
	StatusCode int
	Message    string
	Path       string
	// RetryAfter is the wait the server asked for, or zero.
	RetryAfter time.Duration
}

func (e *APIError) Error() string {
	if e.Message != "" {
		return fmt.Sprintf("ejbca API %s: %d (%s)", e.Path, e.StatusCode, e.Message)
	}
	return fmt.Sprintf("ejbca API %s: %d", e.Path, e.StatusCode)
}

const (
	// noCredentialMessage is what EJBCA answers, with status 403, when a
	// request carried no client certificate that it accepts.
	noCredentialMessage = "no client certificate or OAuth token"
	// disabledMessage is what EJBCA answers, with status 403 and an HTML
	// body, for a REST API that is switched off under System Configuration,
	// Protocol Configuration.
	disabledMessage = "This service has been disabled"
)

// IsUnauthenticated reports whether err says that EJBCA did not accept the
// client certificate as a login.
func IsUnauthenticated(err error) bool {
	var apiErr *APIError
	if !errors.As(err, &apiErr) {
		return false
	}
	return apiErr.StatusCode == http.StatusUnauthorized ||
		apiErr.StatusCode == http.StatusForbidden && strings.Contains(apiErr.Message, noCredentialMessage)
}

// IsDisabled reports whether err says that the REST API of the request is
// switched off on the instance.
func IsDisabled(err error) bool {
	var apiErr *APIError
	if !errors.As(err, &apiErr) {
		return false
	}
	return apiErr.StatusCode == http.StatusForbidden && strings.Contains(apiErr.Message, disabledMessage)
}

// IsForbidden reports whether err is a refusal for an administrator EJBCA
// knows: the roles of the certificate do not include the read.
func IsForbidden(err error) bool {
	var apiErr *APIError
	if !errors.As(err, &apiErr) {
		return false
	}
	return apiErr.StatusCode == http.StatusForbidden && !IsUnauthenticated(err) && !IsDisabled(err)
}

// Classify wraps a refused API call in the matching error kind and returns
// any other error unchanged. A certificate that is no login fails every
// later call the same way, so it is scoped to the asset.
func Classify(err error) error {
	var apiErr *APIError
	if !errors.As(err, &apiErr) {
		return err
	}
	switch {
	case IsUnauthenticated(err):
		return llx.Unauthenticated(err, llx.WithScope(llx.ErrorScope_ERROR_SCOPE_ASSET, ""))
	case IsDisabled(err):
		return llx.NotApplicable(err)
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

// Get performs a GET against the REST API and decodes the JSON body into out.
func (c *EjbcaConnection) Get(ctx context.Context, path string, out any) error {
	return c.do(ctx, http.MethodGet, path, nil, out)
}

// Search performs a POST that reads: EJBCA takes the criteria of a search in
// the body of a POST. Nothing on the instance changes.
func (c *EjbcaConnection) Search(ctx context.Context, path string, criteria any, out any) error {
	return c.do(ctx, http.MethodPost, path, criteria, out)
}

func (c *EjbcaConnection) do(ctx context.Context, method string, path string, in any, out any) error {
	var body io.Reader
	if in != nil {
		raw, err := json.Marshal(in)
		if err != nil {
			return err
		}
		body = bytes.NewReader(raw)
	}
	req, err := http.NewRequestWithContext(ctx, method, c.apiRoot+path, body)
	if err != nil {
		return err
	}
	req.Header.Set("Accept", "application/json")
	if in != nil {
		req.Header.Set("Content-Type", "application/json")
	}

	resp, err := c.client.Do(req)
	if err != nil {
		return fmt.Errorf("ejbca API %s: %w", path, err)
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 1<<30))
	if err != nil {
		return fmt.Errorf("ejbca API %s: read response: %w", path, err)
	}

	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		return newAPIError(resp, path, raw)
	}
	if out == nil {
		return nil
	}
	if err := json.Unmarshal(raw, out); err != nil {
		return llx.MalformedData(fmt.Errorf("ejbca API %s: decode response: %w", path, err))
	}
	return nil
}

func newAPIError(resp *http.Response, path string, raw []byte) *APIError {
	apiErr := &APIError{StatusCode: resp.StatusCode, Path: path}
	var body struct {
		Message string `json:"error_message"`
	}
	if err := json.Unmarshal(raw, &body); err == nil && body.Message != "" {
		apiErr.Message = body.Message
	} else if bytes.Contains(raw, []byte(disabledMessage)) {
		// The one answer that is HTML, not JSON.
		apiErr.Message = disabledMessage
	}
	if s := resp.Header.Get("Retry-After"); s != "" {
		if secs, err := strconv.Atoi(strings.TrimSpace(s)); err == nil && secs > 0 {
			apiErr.RetryAfter = time.Duration(secs) * time.Second
		}
	}
	return apiErr
}

// searchPageSize is the number of certificates asked for per page.
const searchPageSize = 1000

// searchMaxPages stops a walk that a server never ends.
const searchMaxPages = 100000

// SearchPaged walks the pages of a version 2 search and calls add with the
// decoded records of each page. EJBCA numbers pages from 1 and reports no
// reliable total, so the walk ends at the first page that is not full.
func SearchPaged[T any](ctx context.Context, c *EjbcaConnection, path string, criteria []map[string]string, listKey string, add func([]T)) error {
	return searchPaged(ctx, c, path, criteria, listKey, searchPageSize, add)
}

func searchPaged[T any](ctx context.Context, c *EjbcaConnection, path string, criteria []map[string]string, listKey string, pageSize int, add func([]T)) error {
	for page := 1; page <= searchMaxPages; page++ {
		req := map[string]any{
			"pagination": map[string]int{"page_size": pageSize, "current_page": page},
			"criteria":   criteria,
		}
		var res map[string]json.RawMessage
		if err := c.Search(ctx, path, req, &res); err != nil {
			return err
		}
		var items []T
		if raw, ok := res[listKey]; ok && string(raw) != "null" {
			if err := json.Unmarshal(raw, &items); err != nil {
				return llx.MalformedData(fmt.Errorf("ejbca API %s: decode %s: %w", path, listKey, err))
			}
		}
		add(items)
		if len(items) < pageSize {
			return nil
		}
	}
	return fmt.Errorf("ejbca API %s: more than %d pages", path, searchMaxPages)
}
