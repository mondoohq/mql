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
	"strings"
	"time"

	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
)

// nextCursorHeader carries the next page cursor on the Machines API list
// endpoints that page through a response header (machines and volumes).
const nextCursorHeader = "fly-next-cursor"

// maxResponseBytes bounds the body read from one response, so a misbehaving
// endpoint cannot exhaust the provider's memory.
const maxResponseBytes = 64 << 20

// APIError captures a non-2xx response from the Machines API or the GraphQL
// endpoint.
type APIError struct {
	StatusCode int
	Message    string
	Path       string
	RetryAfter time.Duration
}

func (e *APIError) Error() string {
	if e.Message != "" {
		return fmt.Sprintf("fly.io API %s: %d (%s)", e.Path, e.StatusCode, e.Message)
	}
	return fmt.Sprintf("fly.io API %s: %d", e.Path, e.StatusCode)
}

// GraphQLError is returned when the GraphQL endpoint answers 200 with an
// errors array.
type GraphQLError struct {
	Messages []string
}

func (e *GraphQLError) Error() string {
	return "fly.io GraphQL: " + strings.Join(e.Messages, "; ")
}

// Fly answers a refused GraphQL query with HTTP 200 and an errors array. The
// extensions.code is UNAUTHORIZED both for a missing or invalid token and for
// a token whose scope does not cover the object, so the kind is read from the
// message instead.

// Unauthenticated reports whether Fly rejected the token itself ("You must be
// authenticated to view this.").
func (e *GraphQLError) Unauthenticated() bool {
	for _, m := range e.Messages {
		if strings.Contains(strings.ToLower(m), "must be authenticated") {
			return true
		}
	}
	return false
}

// NotAuthorized reports whether Fly refused the query for the token's scope
// ("Not authorized ..."), for example a deploy token asking for the
// organization's members.
func (e *GraphQLError) NotAuthorized() bool {
	for _, m := range e.Messages {
		if strings.HasPrefix(strings.ToLower(strings.TrimSpace(m)), "not authorized") {
			return true
		}
	}
	return false
}

// IsNotFound reports whether err is a 404 response.
func IsNotFound(err error) bool {
	var apiErr *APIError
	return errors.As(err, &apiErr) && apiErr.StatusCode == http.StatusNotFound
}

// Classify wraps a refused API call in the matching error kind (ADR 046) and
// returns any other error unchanged.
func Classify(err error) error {
	var gqlErr *GraphQLError
	if errors.As(err, &gqlErr) {
		switch {
		case gqlErr.Unauthenticated():
			return llx.Unauthenticated(err)
		case gqlErr.NotAuthorized():
			return llx.Forbidden(err)
		}
		return err
	}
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

// AuthorizationHeader returns the Authorization header value for a Fly token.
// Macaroon tokens (`fm1r_`, `fm2_`, possibly several comma-separated) use the
// FlyV1 scheme, which `fly tokens create` already prefixes; any other token is
// a bearer token.
func AuthorizationHeader(token string) string {
	token = strings.TrimSpace(token)
	if strings.HasPrefix(token, "FlyV1 ") || strings.HasPrefix(token, "Bearer ") {
		return token
	}
	for _, part := range strings.Split(token, ",") {
		part = strings.TrimSpace(part)
		if strings.HasPrefix(part, "fm1r_") || strings.HasPrefix(part, "fm2_") || strings.HasPrefix(part, "fm1a_") {
			return "FlyV1 " + token
		}
	}
	return "Bearer " + token
}

func (c *FlyioConnection) newRequest(ctx context.Context, method, u string, body io.Reader) (*http.Request, error) {
	req, err := http.NewRequestWithContext(ctx, method, u, body)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", AuthorizationHeader(c.token))
	req.Header.Set("Accept", "application/json")
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	return req, nil
}

func (c *FlyioConnection) send(req *http.Request, path string) ([]byte, http.Header, error) {
	resp, err := c.client.Do(req)
	if err != nil {
		return nil, nil, fmt.Errorf("fly.io API %s: %w", path, err)
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(io.LimitReader(resp.Body, maxResponseBytes+1))
	if err != nil {
		return nil, nil, fmt.Errorf("fly.io API %s: read response: %w", path, err)
	}
	if len(body) > maxResponseBytes {
		return nil, nil, fmt.Errorf("fly.io API %s: response exceeds %d bytes", path, maxResponseBytes)
	}

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		apiErr := &APIError{StatusCode: resp.StatusCode, Path: path}
		var envelope struct {
			Error string `json:"error"`
		}
		if json.Unmarshal(body, &envelope) == nil {
			apiErr.Message = envelope.Error
		}
		apiErr.RetryAfter = retryAfter(resp.Header, time.Now())
		return nil, nil, apiErr
	}
	return body, resp.Header, nil
}

// get performs a GET against the Machines API.
func (c *FlyioConnection) get(ctx context.Context, path string, query url.Values) ([]byte, http.Header, error) {
	u := c.restURL + path
	if len(query) > 0 {
		u += "?" + query.Encode()
	}
	req, err := c.newRequest(ctx, http.MethodGet, u, nil)
	if err != nil {
		return nil, nil, err
	}
	return c.send(req, path)
}

// Get performs a GET against the Machines API and decodes the JSON body.
func (c *FlyioConnection) Get(ctx context.Context, path string, query url.Values, out any) error {
	body, _, err := c.get(ctx, path, query)
	if err != nil {
		return err
	}
	if err := json.Unmarshal(body, out); err != nil {
		return fmt.Errorf("fly.io API %s: decode response: %w", path, err)
	}
	return nil
}

// maxPages bounds every pagination loop, so an endpoint that keeps handing out
// fresh cursors cannot spin a scan forever.
const maxPages = 10000

// GetHeaderPaged collects a list endpoint whose body is a bare JSON array and
// whose next page cursor arrives in the fly-next-cursor response header. A page
// can be short, or even empty, while more remain, so the loop runs until the
// header is absent.
func GetHeaderPaged[T any](ctx context.Context, c *FlyioConnection, path string, query url.Values) ([]T, error) {
	if query == nil {
		query = url.Values{}
	}
	var results []T
	for range maxPages {
		sent := query.Get("cursor")
		body, header, err := c.get(ctx, path, query)
		if err != nil {
			return nil, err
		}
		var page []T
		if err := json.Unmarshal(body, &page); err != nil {
			return nil, fmt.Errorf("fly.io API %s: decode response: %w", path, err)
		}
		results = append(results, page...)

		next := header.Get(nextCursorHeader)
		if next == "" || next == sent {
			return results, nil
		}
		query.Set("cursor", next)
	}
	return nil, fmt.Errorf("fly.io API %s: pagination did not end after %d pages", path, maxPages)
}

// GetBodyPaged collects a list endpoint that returns its items under key and
// the next page cursor in the body's next_cursor field.
func GetBodyPaged[T any](ctx context.Context, c *FlyioConnection, path string, query url.Values, key string) ([]T, error) {
	if query == nil {
		query = url.Values{}
	}
	var results []T
	for range maxPages {
		sent := query.Get("cursor")
		body, _, err := c.get(ctx, path, query)
		if err != nil {
			return nil, err
		}
		var envelope map[string]json.RawMessage
		if err := json.Unmarshal(body, &envelope); err != nil {
			return nil, fmt.Errorf("fly.io API %s: decode response: %w", path, err)
		}
		if raw, ok := envelope[key]; ok && !isJSONNull(raw) {
			var page []T
			if err := json.Unmarshal(raw, &page); err != nil {
				return nil, fmt.Errorf("fly.io API %s: decode %q: %w", path, key, err)
			}
			results = append(results, page...)
		}

		next := ""
		if raw, ok := envelope["next_cursor"]; ok && !isJSONNull(raw) {
			if err := json.Unmarshal(raw, &next); err != nil {
				return nil, fmt.Errorf("fly.io API %s: decode next_cursor: %w", path, err)
			}
		}
		if next == "" || next == sent {
			return results, nil
		}
		query.Set("cursor", next)
	}
	return nil, fmt.Errorf("fly.io API %s: pagination did not end after %d pages", path, maxPages)
}

func isJSONNull(raw json.RawMessage) bool {
	s := strings.TrimSpace(string(raw))
	return s == "" || s == "null"
}

// GraphQL posts a query to the GraphQL endpoint and decodes its data into out.
// A response with an errors array fails, even when it carries partial data:
// a partial answer about members or tokens reads as a complete one.
func (c *FlyioConnection) GraphQL(ctx context.Context, query string, variables map[string]any, out any) error {
	payload, err := json.Marshal(map[string]any{"query": query, "variables": variables})
	if err != nil {
		return err
	}
	req, err := c.newRequest(ctx, http.MethodPost, c.graphqlURL, bytes.NewReader(payload))
	if err != nil {
		return err
	}
	body, _, err := c.send(req, "/graphql")
	if err != nil {
		return err
	}

	var envelope struct {
		Data   json.RawMessage `json:"data"`
		Errors []struct {
			Message string `json:"message"`
		} `json:"errors"`
	}
	if err := json.Unmarshal(body, &envelope); err != nil {
		return fmt.Errorf("fly.io GraphQL: decode response: %w", err)
	}
	if len(envelope.Errors) > 0 {
		gqlErr := &GraphQLError{}
		for _, e := range envelope.Errors {
			gqlErr.Messages = append(gqlErr.Messages, e.Message)
		}
		// Classify reads the refusals out of the messages; any other GraphQL
		// error stays unclassified.
		return gqlErr
	}
	if isJSONNull(envelope.Data) {
		return errors.New("fly.io GraphQL: response carries no data")
	}
	if err := json.Unmarshal(envelope.Data, out); err != nil {
		return fmt.Errorf("fly.io GraphQL: decode data: %w", err)
	}
	return nil
}

// PageInfo is the Relay page cursor every GraphQL connection carries.
type PageInfo struct {
	HasNextPage bool   `json:"hasNextPage"`
	EndCursor   string `json:"endCursor"`
}

// GraphQLPaged walks a Relay connection. The query must take an $after
// variable; extract returns the page's items and its PageInfo from the decoded
// data. A string "after" in variables starts the walk at that cursor, for a
// nested connection whose first page arrived with its parent.
func GraphQLPaged[D any, T any](ctx context.Context, c *FlyioConnection, query string, variables map[string]any, extract func(*D) ([]T, *PageInfo, error)) ([]T, error) {
	vars := map[string]any{}
	for k, v := range variables {
		vars[k] = v
	}
	var results []T
	sent, _ := vars["after"].(string)
	for range maxPages {
		if sent != "" {
			vars["after"] = sent
		} else {
			delete(vars, "after")
		}
		var data D
		if err := c.GraphQL(ctx, query, vars, &data); err != nil {
			return nil, err
		}
		items, info, err := extract(&data)
		if err != nil {
			return nil, err
		}
		results = append(results, items...)
		if info == nil || !info.HasNextPage || info.EndCursor == "" || info.EndCursor == sent {
			return results, nil
		}
		sent = info.EndCursor
	}
	return nil, fmt.Errorf("fly.io GraphQL: pagination did not end after %d pages", maxPages)
}
