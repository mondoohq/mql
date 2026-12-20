// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package ctlog

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/rs/zerolog/log"
)

// DefaultCrtShURL is the public crt.sh service.
const DefaultCrtShURL = "https://crt.sh/"

const (
	// crtShMaxResponseBytes caps a search response. A domain with the full
	// MaxEntries certificates answers in well under a megabyte.
	crtShMaxResponseBytes = 32 << 20
	userAgent             = "mql-network-provider"
)

// CrtSh searches crt.sh. Requests are serialized and spaced at least
// MinInterval apart, and a request that fails the way crt.sh fails under
// load is retried a bounded number of times.
type CrtSh struct {
	HTTP    *http.Client
	BaseURL string
	// MinInterval is the least time between the start of two requests.
	MinInterval time.Duration
	// Retries is how many times an overloaded answer is retried.
	Retries int
	// Backoff is the wait before the first retry; it doubles each time.
	// A Retry-After hint replaces it when longer, up to MaxBackoff.
	Backoff    time.Duration
	MaxBackoff time.Duration

	mu   sync.Mutex
	last time.Time
}

// NewCrtSh returns a client for the public crt.sh service.
func NewCrtSh() *CrtSh {
	return &CrtSh{
		HTTP:        &http.Client{Timeout: 90 * time.Second},
		BaseURL:     DefaultCrtShURL,
		MinInterval: 2 * time.Second,
		Retries:     2,
		Backoff:     3 * time.Second,
		MaxBackoff:  30 * time.Second,
	}
}

var (
	defaultSourceOnce sync.Once
	defaultSource     *CrtSh
)

// DefaultSource is shared across lookups so the request spacing holds for the
// whole process.
func DefaultSource() Source {
	defaultSourceOnce.Do(func() { defaultSource = NewCrtSh() })
	return defaultSource
}

func (c *CrtSh) Name() string { return "crt.sh" }

// crtShEntry is one element of crt.sh's JSON output.
type crtShEntry struct {
	IssuerCAID     *int64 `json:"issuer_ca_id"`
	IssuerName     string `json:"issuer_name"`
	CommonName     string `json:"common_name"`
	NameValue      string `json:"name_value"`
	ID             int64  `json:"id"`
	EntryTimestamp string `json:"entry_timestamp"`
	NotBefore      string `json:"not_before"`
	NotAfter       string `json:"not_after"`
	SerialNumber   string `json:"serial_number"`
}

// Search returns the unexpired certificates crt.sh holds for domain and its
// subdomains, deduplicated (a precertificate and its final certificate count
// once) and capped at MaxEntries.
func (c *CrtSh) Search(ctx context.Context, domain string) ([]Entry, error) {
	d, err := NormalizeDomain(domain)
	if err != nil {
		return nil, err
	}
	q := url.Values{}
	q.Set("q", d)
	q.Set("output", "json")
	q.Set("exclude", "expired")
	q.Set("deduplicate", "Y")
	u := c.BaseURL + "?" + q.Encode()

	body, err := c.get(ctx, u, "application/json")
	if err != nil {
		return nil, err
	}
	var raw []crtShEntry
	if err := json.Unmarshal(body, &raw); err != nil {
		return nil, &MalformedError{URL: u, Err: err}
	}
	entries := decodeCrtSh(raw)
	entries, truncated := limitEntries(entries, MaxEntries)
	if truncated {
		log.Warn().Str("domain", d).Int("kept", MaxEntries).Msg("crt.sh returned more certificates than the cap; keeping the newest")
	}
	return entries, nil
}

// CertificatePEM downloads one certificate from crt.sh by its ID.
func (c *CrtSh) CertificatePEM(ctx context.Context, id int64) ([]byte, error) {
	u := c.BaseURL + "?d=" + strconv.FormatInt(id, 10)
	body, err := c.get(ctx, u, "application/x-pem-file")
	if err != nil {
		return nil, err
	}
	if !strings.Contains(string(body), "-----BEGIN CERTIFICATE-----") {
		return nil, &MalformedError{URL: u, Err: errors.New("response is not a PEM certificate")}
	}
	return body, nil
}

func decodeCrtSh(raw []crtShEntry) []Entry {
	out := make([]Entry, 0, len(raw))
	seen := make(map[int64]bool, len(raw))
	for _, r := range raw {
		if seen[r.ID] {
			continue
		}
		seen[r.ID] = true
		out = append(out, Entry{
			ID:             r.ID,
			IssuerCAID:     r.IssuerCAID,
			IssuerName:     r.IssuerName,
			CommonName:     r.CommonName,
			NameValue:      splitNames(r.NameValue),
			SerialNumber:   strings.ToLower(r.SerialNumber),
			NotBefore:      parseCrtShTime(r.NotBefore),
			NotAfter:       parseCrtShTime(r.NotAfter),
			EntryTimestamp: parseCrtShTime(r.EntryTimestamp),
		})
	}
	return out
}

// splitNames reads crt.sh's name_value, which joins names with newlines.
func splitNames(s string) []string {
	out := []string{}
	seen := map[string]bool{}
	for _, n := range strings.Split(s, "\n") {
		n = strings.ToLower(strings.TrimSpace(n))
		if n == "" || seen[n] {
			continue
		}
		seen[n] = true
		out = append(out, n)
	}
	return out
}

// parseCrtShTime reads crt.sh timestamps, which carry no zone and are UTC,
// with or without fractional seconds.
func parseCrtShTime(s string) *time.Time {
	s = strings.TrimSpace(s)
	if s == "" {
		return nil
	}
	for _, layout := range []string{"2006-01-02T15:04:05.999999999", time.RFC3339Nano} {
		if t, err := time.Parse(layout, s); err == nil {
			t = t.UTC()
			return &t
		}
	}
	return nil
}

// retryable reports answers crt.sh gives when overloaded. crt.sh answers a
// query with no results as 200 and an empty array; a 404 for a search or a
// download it served moments before is its backend failing, so it is
// treated as an outage rather than as "nothing found".
func retryable(status int) bool {
	switch status {
	case http.StatusNotFound, http.StatusTooManyRequests, http.StatusBadGateway,
		http.StatusServiceUnavailable, http.StatusGatewayTimeout:
		return true
	}
	return false
}

func (c *CrtSh) get(ctx context.Context, u, accept string) ([]byte, error) {
	backoff := c.Backoff
	for attempt := 0; ; attempt++ {
		body, err := c.getOnce(ctx, u, accept)
		var httpErr *HTTPError
		if err == nil || !errors.As(err, &httpErr) || !retryable(httpErr.StatusCode) || attempt >= c.Retries {
			return body, err
		}
		wait := backoff
		if httpErr.RetryAfter > wait {
			wait = httpErr.RetryAfter
		}
		if c.MaxBackoff > 0 && wait > c.MaxBackoff {
			wait = c.MaxBackoff
		}
		log.Debug().Str("url", u).Int("status", httpErr.StatusCode).Dur("wait", wait).Msg("crt.sh request failed, retrying")
		select {
		case <-ctx.Done():
			return nil, err
		case <-time.After(wait):
		}
		backoff *= 2
	}
}

// getOnce sends one request, holding the client's lock so requests run one
// at a time and at least MinInterval apart.
func (c *CrtSh) getOnce(ctx context.Context, u, accept string) ([]byte, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if wait := c.MinInterval - time.Since(c.last); wait > 0 && !c.last.IsZero() {
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(wait):
		}
	}
	c.last = time.Now()

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", accept)
	req.Header.Set("User-Agent", userAgent)
	res, err := c.HTTP.Do(req)
	if err != nil {
		return nil, err
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		_, _ = io.Copy(io.Discard, io.LimitReader(res.Body, 1<<20))
		return nil, &HTTPError{URL: u, StatusCode: res.StatusCode, RetryAfter: parseRetryAfter(res.Header.Get("Retry-After"), time.Now())}
	}
	body, err := io.ReadAll(io.LimitReader(res.Body, crtShMaxResponseBytes+1))
	if err != nil {
		return nil, err
	}
	if len(body) > crtShMaxResponseBytes {
		return nil, &MalformedError{URL: u, Err: errors.New("response exceeds " + strconv.Itoa(crtShMaxResponseBytes) + " bytes")}
	}
	return body, nil
}

// parseRetryAfter reads a Retry-After header in either of its two forms,
// delay-seconds or an HTTP date.
func parseRetryAfter(v string, now time.Time) time.Duration {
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
