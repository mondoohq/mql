// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package connection

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"
)

// Pagination headers of the v2 API. A list request names the page size and,
// after the first page, the cursor the previous response returned.
const (
	headerPaginationSize       = "X-Pagination-Size"
	headerPaginationCursor     = "X-Pagination-Cursor"
	headerPaginationCursorNext = "X-Pagination-Cursor-Next"
)

// v2PageSize is the number of records requested per page from a v2 list
// endpoint.
const v2PageSize = 100

// maxPages bounds a paginated walk so an endpoint answering with a stationary
// cursor cannot loop forever.
const maxPages = 1000

// Get performs an authenticated GET against the API and decodes the JSON body
// into out. Paths starting with /v2/ go to the v2 API, every other path to
// the v1 API.
func (c *OvhcloudConnection) Get(ctx context.Context, path string, out any) error {
	resp, err := c.send(ctx, path, nil)
	if err != nil {
		return err
	}
	return c.client.UnmarshalResponse(resp, out)
}

// send builds, signs and sends a GET request, retrying answers that say
// "try again later": 429 waits for the Retry-After the API names (or a
// backoff when it names none) while the total wait stays under
// maxRetryWait, and 502, 503 and 504 are retried twice with exponential
// backoff. Every call is a read, so a retry cannot repeat a change. Each
// attempt is signed anew, since the signature carries a timestamp.
//
// The SDK's NewRequest writes the timeout of its HTTP client on every call,
// which races when fields are read in parallel. Requests are therefore built
// one at a time, and sent with the connection's own HTTP client, which no
// request building touches.
func (c *OvhcloudConnection) send(ctx context.Context, path string, headers map[string]string) (*http.Response, error) {
	var waited time.Duration
	unavailableRetries := 0
	for attempt := 0; ; attempt++ {
		c.requestLock.Lock()
		req, err := c.client.NewRequest(http.MethodGet, path, nil, true)
		c.requestLock.Unlock()
		if err != nil {
			return nil, err
		}
		req = req.WithContext(ctx)
		for k, v := range headers {
			req.Header.Set(k, v)
		}
		resp, err := c.httpClient.Do(req)
		if err != nil {
			return nil, err
		}

		var wait time.Duration
		switch resp.StatusCode {
		case http.StatusTooManyRequests:
			wait = retryAfter(resp.Header.Get("Retry-After"), time.Now())
			if wait <= 0 {
				wait = backoff(attempt)
			}
		case http.StatusBadGateway, http.StatusServiceUnavailable, http.StatusGatewayTimeout:
			if unavailableRetries >= maxUnavailableRetries {
				return limitBody(resp), nil
			}
			unavailableRetries++
			wait = backoff(unavailableRetries - 1)
		default:
			return limitBody(resp), nil
		}
		if waited+wait > maxRetryWait {
			// The API asks for a longer wait than a scan should block on:
			// hand the answer back so the caller sees 429 or 5xx.
			return limitBody(resp), nil
		}
		drain(resp)
		if err := sleep(ctx, wait); err != nil {
			return nil, err
		}
		waited += wait
	}
}

// Retry bounds of send.
const (
	maxRetryWait          = 60 * time.Second
	maxUnavailableRetries = 2
	baseBackoff           = time.Second
	// maxBodyBytes bounds how much of one response is read into memory.
	maxBodyBytes = 64 << 20
)

// sleep waits d or until ctx ends. Tests replace it to run without delay.
var sleep = func(ctx context.Context, d time.Duration) error {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}

// backoff is the wait before retry n (0-based): 1s, 2s, 4s, ...
func backoff(n int) time.Duration {
	if n > 5 {
		n = 5
	}
	return baseBackoff << n
}

// retryAfter decodes a Retry-After header, given in seconds or as an HTTP
// date. It returns 0 when the header is absent or unreadable.
func retryAfter(v string, now time.Time) time.Duration {
	v = strings.TrimSpace(v)
	if v == "" {
		return 0
	}
	if secs, err := strconv.Atoi(v); err == nil {
		if secs < 0 {
			return 0
		}
		return time.Duration(secs) * time.Second
	}
	if t, err := http.ParseTime(v); err == nil {
		if d := t.Sub(now); d > 0 {
			return d
		}
	}
	return 0
}

// drain discards what is left of a response the caller will not read, so
// the connection can be reused.
func drain(resp *http.Response) {
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 1<<20))
	_ = resp.Body.Close()
}

// limitBody caps how much of the body a decoder can read.
func limitBody(resp *http.Response) *http.Response {
	resp.Body = struct {
		io.Reader
		io.Closer
	}{io.LimitReader(resp.Body, maxBodyBytes), resp.Body}
	return resp
}

// GetV2List walks the cursor pagination of a v2 list endpoint and returns
// every record. Each response carries the cursor of the next page in the
// X-Pagination-Cursor-Next header; the walk ends when the header is absent.
func GetV2List[T any](ctx context.Context, c *OvhcloudConnection, path string) ([]T, error) {
	var all []T
	cursor := ""
	for range maxPages {
		headers := map[string]string{headerPaginationSize: strconv.Itoa(v2PageSize)}
		if cursor != "" {
			headers[headerPaginationCursor] = cursor
		}
		resp, err := c.send(ctx, path, headers)
		if err != nil {
			return nil, err
		}
		next := resp.Header.Get(headerPaginationCursorNext)

		var page []T
		if err := c.client.UnmarshalResponse(resp, &page); err != nil {
			return nil, err
		}
		all = append(all, page...)

		if next == "" {
			return all, nil
		}
		if next == cursor {
			return nil, fmt.Errorf("ovhcloud API %s: pagination cursor did not advance", path)
		}
		cursor = next
	}
	return nil, fmt.Errorf("ovhcloud API %s: stopped after %d pages", path, maxPages)
}
