// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package connection

import (
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	duoapi "github.com/duosecurity/duo_api_golang"
	"go.mondoo.com/mql/llx"
)

// requestTimeout bounds one Admin API request.
const requestTimeout = 60 * time.Second

// gatewayRetries is how often a request that got a 502, 503 or 504 is sent
// again, after gatewayBackoff and then twice that. A 429 is retried by the
// Duo SDK itself, with exponential backoff up to 32 seconds.
const (
	gatewayRetries = 2
	gatewayBackoff = time.Second
)

// maxPages bounds an offset walk, so a server that keeps answering with the
// same next_offset cannot hold a scan forever. At the Admin API's maximum page
// size of 500 (300 for some endpoints) it allows well over a million objects.
const maxPages = 5000

// Admin API permissions, as Duo names them on the Admin API application.
const (
	PermReadResource    = "Grant read resource"
	PermSettings        = "Grant settings"
	PermReadInformation = "Grant read information"
	PermReadLog         = "Grant read log"
	PermAdministrators  = "Grant administrators"
	PermApplications    = "Grant applications"
)

// signedCaller is the part of the Duo SDK client the provider uses: one
// request with a v5 (HMAC-SHA512) signature.
type signedCaller interface {
	JSONSignedCall(method string, uri string, params duoapi.JSONParams, options ...duoapi.DuoApiOption) (*http.Response, []byte, error)
}

// Client reads the Duo Admin API. Every request is a GET, signed with the
// integration key and secret key by the Duo SDK. It uses the v5 signature,
// which every Admin API endpoint accepts and the policies endpoints require.
// It never writes to the account.
type Client struct {
	api signedCaller
	// sleep waits between retries; tests replace it.
	sleep func(time.Duration)
}

// NewClient builds a client for the Admin API at host (for example
// "api-xxxxxxxx.duosecurity.com"). httpClient replaces the SDK's transport
// when set, which the tests use to reach a local TLS server.
func NewClient(integrationKey, secretKey, host string, httpClient *http.Client) *Client {
	api := duoapi.NewDuoApi(integrationKey, secretKey, host, "mql", duoapi.SetTimeout(requestTimeout))
	if httpClient != nil {
		api.SetCustomHTTPClient(httpClient)
	}
	return &Client{api: api, sleep: time.Sleep}
}

// envelope is the frame of every Admin API answer.
type envelope struct {
	Stat          string          `json:"stat"`
	Response      json.RawMessage `json:"response"`
	Metadata      json.RawMessage `json:"metadata"`
	Code          int             `json:"code"`
	Message       string          `json:"message"`
	MessageDetail string          `json:"message_detail"`
}

// offsetMetadata is the paging metadata of the offset-based list endpoints.
type offsetMetadata struct {
	NextOffset   *json.Number `json:"next_offset"`
	TotalObjects *json.Number `json:"total_objects"`
}

// APIError is an Admin API answer with stat FAIL or a status that is not a
// success.
type APIError struct {
	StatusCode    int
	Code          int
	Message       string
	MessageDetail string
	Endpoint      string
}

func (e *APIError) Error() string {
	msg := e.Message
	if e.MessageDetail != "" {
		msg += ": " + e.MessageDetail
	}
	if msg == "" {
		msg = http.StatusText(e.StatusCode)
	}
	if e.Code != 0 {
		return fmt.Sprintf("Duo Admin API %s returned %d (code %d): %s", e.Endpoint, e.StatusCode, e.Code, msg)
	}
	return fmt.Sprintf("Duo Admin API %s returned %d: %s", e.Endpoint, e.StatusCode, msg)
}

// Get reads one Admin API endpoint. It returns the raw response and metadata
// members of the envelope. A refusal comes back as a classified error that
// names permission, the Admin API grant the endpoint needs.
func (c *Client) Get(endpoint string, params url.Values, permission string) (json.RawMessage, json.RawMessage, error) {
	if params == nil {
		params = url.Values{}
	}
	jsonParams := duoapi.JSONParams{}
	for k, v := range params {
		if len(v) != 0 {
			jsonParams[k] = v[0]
		}
	}
	resp, body, err := c.call(endpoint, jsonParams)
	if err != nil {
		return nil, nil, transportError(err)
	}

	var env envelope
	decodeErr := json.Unmarshal(body, &env)
	if resp.StatusCode < 200 || resp.StatusCode >= 300 || env.Stat != "OK" {
		apiErr := &APIError{StatusCode: resp.StatusCode, Endpoint: endpoint}
		if decodeErr == nil {
			apiErr.Code = env.Code
			apiErr.Message = env.Message
			apiErr.MessageDetail = env.MessageDetail
		}
		if resp.StatusCode >= 200 && resp.StatusCode < 300 && decodeErr != nil {
			return nil, nil, llx.MalformedData(fmt.Errorf("cannot decode the answer of the Duo Admin API for %s: %w", endpoint, decodeErr))
		}
		return nil, nil, classify(apiErr, resp.Header, permission)
	}
	return env.Response, env.Metadata, nil
}

// call sends one signed GET and retries it while the answer is a gateway
// error (502, 503, 504), which a load balancer in front of the Admin API
// returns for a moment. Every request is a read, so retrying is safe.
func (c *Client) call(endpoint string, params duoapi.JSONParams) (*http.Response, []byte, error) {
	wait := gatewayBackoff
	for attempt := 0; ; attempt++ {
		resp, body, err := c.api.JSONSignedCall(http.MethodGet, endpoint, params, duoapi.UseTimeout)
		if err == nil && resp == nil {
			return nil, nil, fmt.Errorf("the Duo Admin API returned no response for %s", endpoint)
		}
		if err != nil || attempt == gatewayRetries || !isGatewayError(resp.StatusCode) {
			return resp, body, err
		}
		c.sleep(wait)
		wait *= 2
	}
}

func isGatewayError(status int) bool {
	return status == http.StatusBadGateway || status == http.StatusServiceUnavailable || status == http.StatusGatewayTimeout
}

// ListOffset walks an offset-paged list endpoint, page by page, and hands
// each page's response array to page. limit is the page size.
func (c *Client) ListOffset(endpoint string, params url.Values, limit int, permission string, page func(json.RawMessage) error) error {
	if params == nil {
		params = url.Values{}
	}
	offset := 0
	for i := 0; i < maxPages; i++ {
		p := cloneValues(params)
		p.Set("limit", strconv.Itoa(limit))
		p.Set("offset", strconv.Itoa(offset))
		resp, meta, err := c.Get(endpoint, p, permission)
		if err != nil {
			return err
		}
		if err := page(resp); err != nil {
			return llx.MalformedData(fmt.Errorf("cannot decode the answer of the Duo Admin API for %s: %w", endpoint, err))
		}
		next, ok, err := nextOffset(meta)
		if err != nil {
			return llx.MalformedData(fmt.Errorf("cannot read the paging metadata of %s: %w", endpoint, err))
		}
		if !ok {
			return nil
		}
		if next <= offset {
			return fmt.Errorf("the Duo Admin API returned next_offset %d after offset %d for %s, stopping to avoid a loop", next, offset, endpoint)
		}
		offset = next
	}
	return fmt.Errorf("the Duo Admin API returned more than %d pages for %s", maxPages, endpoint)
}

// nextOffset reads metadata.next_offset. ok is false when there is no next
// page: the member is absent or null, or there is no metadata at all.
func nextOffset(meta json.RawMessage) (int, bool, error) {
	if len(meta) == 0 || string(meta) == "null" {
		return 0, false, nil
	}
	var m offsetMetadata
	if err := json.Unmarshal(meta, &m); err != nil {
		return 0, false, err
	}
	if m.NextOffset == nil || m.NextOffset.String() == "" {
		return 0, false, nil
	}
	n, err := strconv.Atoi(m.NextOffset.String())
	if err != nil {
		return 0, false, fmt.Errorf("next_offset %q is not a number", m.NextOffset.String())
	}
	return n, true, nil
}

func cloneValues(v url.Values) url.Values {
	out := make(url.Values, len(v))
	for k, vals := range v {
		out[k] = append([]string(nil), vals...)
	}
	return out
}

// classify turns a refusal into an error of the kind Duo stated. The Admin
// API answers 401 for a missing, unknown or badly signed integration key
// (codes 40101 to 40105), 403 for an integration that lacks the grant the
// endpoint needs (40301), and 429 once the account's rate limit is spent.
func classify(apiErr *APIError, header http.Header, permission string) error {
	switch status := apiErr.StatusCode; {
	case status == http.StatusUnauthorized:
		// Every later call on this connection fails the same way.
		return llx.Unauthenticated(apiErr, llx.WithScope(llx.ErrorScope_ERROR_SCOPE_ASSET, ""))
	case status == http.StatusForbidden:
		if permission != "" {
			return llx.Forbidden(apiErr, llx.WithPermissions(permission))
		}
		return llx.Forbidden(apiErr)
	case status == http.StatusNotFound:
		return llx.NotFound(apiErr)
	case status == http.StatusTooManyRequests:
		var opts []llx.ErrorOption
		if secs, err := strconv.Atoi(strings.TrimSpace(header.Get("Retry-After"))); err == nil && secs >= 0 {
			opts = append(opts, llx.WithRetryAfter(time.Duration(secs)*time.Second))
		}
		return llx.TooManyRequests(apiErr, opts...)
	case status >= 500:
		return llx.Unavailable(apiErr)
	default:
		return apiErr
	}
}

// transportError classifies a request that got no answer.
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
