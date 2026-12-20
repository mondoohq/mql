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
)

// Client talks to the Akeyless v2 API. Every command is a POST to
// <gateway>/<command> with a JSON body that carries the token.
type Client struct {
	baseURL  string
	http     *http.Client
	token    string
	accessID string

	retry retryPolicy
	// maxBody bounds the size of one answer.
	maxBody int64
}

// maxResponseBytes bounds one API answer. The largest answers are pages of
// list-items; anything beyond this is not an answer the provider can hold.
const maxResponseBytes = 256 << 20

// ErrResponseTooLarge is an answer longer than the client reads.
var ErrResponseTooLarge = errors.New("response too large")

func NewClient(baseURL string, httpClient *http.Client) *Client {
	if httpClient == nil {
		httpClient = http.DefaultClient
	}
	return &Client{
		baseURL: strings.TrimRight(baseURL, "/"),
		http:    httpClient,
		retry:   defaultRetryPolicy(),
		maxBody: maxResponseBytes,
	}
}

// retryPolicy decides how a rate-limited (429) or briefly unavailable
// (502, 503, 504) answer is retried. Every command the provider sends is a
// read, so a retry never repeats a change.
type retryPolicy struct {
	// maxWait caps the total time one request spends waiting between
	// attempts.
	maxWait time.Duration
	// serverErrorRetries is how often a 502, 503 or 504 is retried.
	serverErrorRetries int
	// backoff is the first wait when the answer names none; it doubles
	// with every retry.
	backoff time.Duration
	sleep   func(ctx context.Context, d time.Duration) error
}

func defaultRetryPolicy() retryPolicy {
	return retryPolicy{maxWait: 60 * time.Second, serverErrorRetries: 2, backoff: time.Second, sleep: sleepCtx}
}

func sleepCtx(ctx context.Context, d time.Duration) error {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}

// retryState counts the retries of one request.
type retryState struct {
	waited        time.Duration
	rateRetries   int
	serverRetries int
}

// next returns how long to wait before retrying the answer, and false when
// it is not retried: a status that is not transient, a 5xx retried too
// often, or a wait that would exceed maxWait.
func (p retryPolicy) next(st *retryState, apiErr *APIError) (time.Duration, bool) {
	var wait time.Duration
	switch apiErr.StatusCode {
	case http.StatusTooManyRequests:
		wait = apiErr.RetryAfter
		if wait <= 0 {
			wait = p.backoff << st.rateRetries
		}
		st.rateRetries++
	case http.StatusBadGateway, http.StatusServiceUnavailable, http.StatusGatewayTimeout:
		if st.serverRetries >= p.serverErrorRetries {
			return 0, false
		}
		wait = p.backoff << st.serverRetries
		if apiErr.RetryAfter > wait {
			wait = apiErr.RetryAfter
		}
		st.serverRetries++
	default:
		return 0, false
	}
	if wait <= 0 || st.waited+wait > p.maxWait {
		return 0, false
	}
	st.waited += wait
	return wait, true
}

// parseRetryAfter reads a Retry-After header in seconds or as an HTTP date.
func parseRetryAfter(v string, now time.Time) time.Duration {
	v = strings.TrimSpace(v)
	if v == "" {
		return 0
	}
	if s, err := strconv.Atoi(v); err == nil {
		if s <= 0 {
			return 0
		}
		return time.Duration(s) * time.Second
	}
	if t, err := http.ParseTime(v); err == nil && t.After(now) {
		return t.Sub(now)
	}
	return 0
}

// APIError is a non-2xx answer from the Akeyless API.
type APIError struct {
	StatusCode int
	Command    string
	Message    string
	RetryAfter time.Duration
}

func (e *APIError) Error() string {
	if e.Message != "" {
		return fmt.Sprintf("akeyless API %s: %d: %s", e.Command, e.StatusCode, e.Message)
	}
	return fmt.Sprintf("akeyless API %s: %d", e.Command, e.StatusCode)
}

// Classify wraps a refused API call in the matching error kind (ADR 046) and
// returns any other error unchanged.
func Classify(err error) error {
	var apiErr *APIError
	if !errors.As(err, &apiErr) {
		return err
	}
	switch {
	case apiErr.StatusCode == http.StatusUnauthorized:
		// The token is the only credential; once it is refused, every later
		// call on this connection is refused the same way.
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

// post sends one command and decodes the answer into out.
func (c *Client) post(ctx context.Context, command string, body map[string]any, out any) error {
	if body == nil {
		body = map[string]any{}
	}
	if c.token != "" {
		body["token"] = c.token
	}
	payload, err := json.Marshal(body)
	if err != nil {
		return err
	}
	var st retryState
	for {
		data, apiErr, err := c.send(ctx, command, payload)
		if err != nil {
			return err
		}
		if apiErr == nil {
			if out == nil {
				return nil
			}
			if err := json.Unmarshal(data, out); err != nil {
				return llx.MalformedData(fmt.Errorf("akeyless API %s: decode response: %w", command, err))
			}
			return nil
		}
		wait, ok := c.retry.next(&st, apiErr)
		if !ok {
			return apiErr
		}
		if err := c.retry.sleep(ctx, wait); err != nil {
			return apiErr
		}
	}
}

// send makes one attempt of a command. It returns the answer of a 2xx, an
// *APIError for any other status, or an error when no answer arrived.
func (c *Client) send(ctx context.Context, command string, payload []byte) ([]byte, *APIError, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.baseURL+"/"+command, bytes.NewReader(payload))
	if err != nil {
		return nil, nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")

	resp, err := c.http.Do(req)
	if err != nil {
		return nil, nil, fmt.Errorf("akeyless API %s: %w", command, err)
	}
	defer resp.Body.Close()

	data, err := io.ReadAll(io.LimitReader(resp.Body, c.maxBody+1))
	if err != nil {
		return nil, nil, fmt.Errorf("akeyless API %s: read response: %w", command, err)
	}
	if int64(len(data)) > c.maxBody {
		return nil, nil, fmt.Errorf("akeyless API %s: %w (%d bytes)", command, ErrResponseTooLarge, c.maxBody)
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, &APIError{
			StatusCode: resp.StatusCode,
			Command:    command,
			Message:    errorMessage(data),
			RetryAfter: parseRetryAfter(resp.Header.Get("Retry-After"), time.Now()),
		}, nil
	}
	return data, nil, nil
}

// errorMessage reads the message of an error answer. The API answers
// {"error": "..."}; anything else is kept as text, truncated.
func errorMessage(data []byte) string {
	var envelope struct {
		Error   string `json:"error"`
		Message string `json:"message"`
	}
	if json.Unmarshal(data, &envelope) == nil {
		if envelope.Error != "" {
			return envelope.Error
		}
		if envelope.Message != "" {
			return envelope.Message
		}
	}
	msg := strings.TrimSpace(string(data))
	if len(msg) > 200 {
		msg = msg[:200]
	}
	return msg
}

// Authenticate exchanges an access ID and access key for a token.
func (c *Client) Authenticate(ctx context.Context, accessID, accessKey string) error {
	var out struct {
		Token string `json:"token"`
	}
	err := c.post(ctx, "auth", map[string]any{
		"access-type": "access_key",
		"access-id":   accessID,
		"access-key":  accessKey,
	}, &out)
	if err != nil {
		return fmt.Errorf("failed to authenticate to Akeyless: %w", Classify(err))
	}
	if out.Token == "" {
		return errors.New("failed to authenticate to Akeyless: the auth answer carries no token")
	}
	c.token = out.Token
	return nil
}

// maxPages guards against a server that never stops handing out new
// pagination tokens.
const maxPages = 10000

// listPaged follows next_page tokens until the API returns none, collecting
// what pick extracts from every page.
func listPaged[P any, T any](ctx context.Context, c *Client, command string, body map[string]any, pick func(*P) ([]T, string)) ([]T, error) {
	var all []T
	cursor := ""
	seen := map[string]bool{}
	for page := 0; page < maxPages; page++ {
		req := map[string]any{}
		for k, v := range body {
			req[k] = v
		}
		if cursor != "" {
			req["pagination-token"] = cursor
		}
		var out P
		if err := c.post(ctx, command, req, &out); err != nil {
			return nil, err
		}
		res, next := pick(&out)
		all = append(all, res...)
		if next == "" {
			return all, nil
		}
		// A token seen before means the server cycles through pages; the
		// walk would never end and every page would be counted again.
		if seen[next] {
			return nil, fmt.Errorf("akeyless API %s: pagination cursor %q repeated", command, next)
		}
		seen[next] = true
		cursor = next
	}
	return nil, fmt.Errorf("akeyless API %s: more than %d pages", command, maxPages)
}

func (c *Client) ListAuthMethods(ctx context.Context) ([]AuthMethod, error) {
	return listPaged(ctx, c, "list-auth-methods", nil, func(p *struct {
		AuthMethods []AuthMethod `json:"auth_methods"`
		NextPage    string       `json:"next_page"`
	}) ([]AuthMethod, string) {
		return p.AuthMethods, p.NextPage
	})
}

func (c *Client) ListRoles(ctx context.Context) ([]Role, error) {
	return listPaged(ctx, c, "list-roles", nil, func(p *struct {
		Roles    []Role `json:"roles"`
		NextPage string `json:"next_page"`
	}) ([]Role, string) {
		return p.Roles, p.NextPage
	})
}

func (c *Client) ListTargets(ctx context.Context) ([]Target, error) {
	return listPaged(ctx, c, "list-targets", nil, func(p *struct {
		Targets  []Target `json:"targets"`
		NextPage string   `json:"next_page"`
	}) ([]Target, string) {
		return p.Targets, p.NextPage
	})
}

// ListItems lists every item of the account, from the root folder down.
// Personal items are not part of the account inventory. auto-pagination is
// set explicitly: with it disabled the API answers only the first 1000 items
// (akeyless-go v5 ListItems.AutoPagination); enabled, it hands out next_page
// tokens, which listPaged follows.
func (c *Client) ListItems(ctx context.Context) ([]Item, error) {
	return listPaged(ctx, c, "list-items", map[string]any{"path": "/", "auto-pagination": "enabled"}, func(p *struct {
		Items    []Item `json:"items"`
		NextPage string `json:"next_page"`
	}) ([]Item, string) {
		return p.Items, p.NextPage
	})
}

// ListGateways lists the gateway clusters of the account. list-gateways
// takes no pagination token and answers with every cluster at once
// (akeyless-go v5 ListGateways and GatewaysListResponse), so there is no
// page to follow.
func (c *Client) ListGateways(ctx context.Context) ([]Gateway, error) {
	var out struct {
		Clusters []Gateway `json:"clusters"`
	}
	if err := c.post(ctx, "list-gateways", nil, &out); err != nil {
		return nil, err
	}
	return out.Clusters, nil
}

func (c *Client) GetAccountSettings(ctx context.Context) (*AccountSettings, error) {
	var out AccountSettings
	if err := c.post(ctx, "get-account-settings", nil, &out); err != nil {
		return nil, err
	}
	return &out, nil
}
