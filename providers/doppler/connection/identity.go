// Copyright Mondoo, Inc. 2024, 2027
// SPDX-License-Identifier: BUSL-1.1

package connection

import (
	"bytes"
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"sync"
	"time"

	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
)

// OIDCAuthPath is the Doppler endpoint that exchanges an OIDC token for a
// short-lived service account token (service account identities).
// https://docs.doppler.com/reference/auth-oidc
const OIDCAuthPath = "/v3/auth/oidc"

// maxRefreshMargin is how long before expiry an exchanged token is replaced.
// A token with a shorter lifetime is replaced after half of it.
const maxRefreshMargin = time.Minute

// identityExchange holds the short-lived service account token obtained from
// a service account identity and exchanges the workload's OIDC token again
// before it expires or after the API rejected it.
type identityExchange struct {
	identity  string
	tokenFile string
	now       func() time.Time

	mu sync.Mutex
	// token is the current service account token, empty before the first
	// exchange and after a rejection.
	token string
	// refreshAt is when token is replaced; zero when the answer carried no
	// expiry, then only a rejection replaces it.
	refreshAt time.Time
}

func newIdentityExchange(identity, tokenFile string) *identityExchange {
	return &identityExchange{identity: identity, tokenFile: tokenFile, now: time.Now}
}

// oidcAuthRequest is the body of POST /v3/auth/oidc.
type oidcAuthRequest struct {
	Identity string `json:"identity"`
	Token    string `json:"token"`
}

// oidcAuthResponse is the answer of POST /v3/auth/oidc. expires_at is
// documented without a format; the Doppler CLI reads it as a string.
type oidcAuthResponse struct {
	Token     string `json:"token"`
	ExpiresAt string `json:"expires_at"`
}

// readIdentityToken reads the OIDC token from the file. The file is read on
// every exchange because CI systems and Kubernetes rotate it.
func readIdentityToken(path string) (string, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return "", fmt.Errorf("doppler: read identity token file: %w", err)
	}
	tok := strings.TrimSpace(string(b))
	if tok == "" {
		return "", fmt.Errorf("doppler: identity token file %s is empty", path)
	}
	return tok, nil
}

// accessToken returns the bearer token for the next request.
func (c *DopplerConnection) accessToken(ctx context.Context) (string, error) {
	if c.wif == nil {
		return c.token, nil
	}
	return c.wif.get(ctx, c, "")
}

// get returns the current service account token and exchanges a new one when
// there is none, it is due for refresh, or it equals rejected (the token a
// request just saw refused). Comparing against rejected keeps concurrent
// requests that failed with the same token from exchanging once each.
func (w *identityExchange) get(ctx context.Context, c *DopplerConnection, rejected string) (string, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.token != "" && !sameToken(w.token, rejected) && (w.refreshAt.IsZero() || w.now().Before(w.refreshAt)) {
		return w.token, nil
	}
	w.token = ""
	tok, refreshAt, err := w.exchange(ctx, c)
	if err != nil {
		return "", err
	}
	w.token, w.refreshAt = tok, refreshAt
	return tok, nil
}

// exchange posts the identity and the OIDC token to the Doppler API. A 429
// or gateway error is retried like any other request, reading the token file
// again for each attempt.
func (w *identityExchange) exchange(ctx context.Context, c *DopplerConnection) (string, time.Time, error) {
	body, err := c.withRetry(ctx, func() ([]byte, error) {
		oidcToken, err := readIdentityToken(w.tokenFile)
		if err != nil {
			return nil, err
		}
		reqBody, err := json.Marshal(oidcAuthRequest{Identity: w.identity, Token: oidcToken})
		if err != nil {
			return nil, err
		}
		return c.send(ctx, http.MethodPost, OIDCAuthPath, c.baseURL+OIDCAuthPath, "", reqBody)
	})
	if err != nil {
		return "", time.Time{}, classifyExchange(err)
	}

	var res oidcAuthResponse
	if err := json.Unmarshal(body, &res); err != nil {
		return "", time.Time{}, llx.MalformedData(fmt.Errorf("doppler API %s: decode response: %w", OIDCAuthPath, err))
	}
	if res.Token == "" {
		return "", time.Time{}, llx.MalformedData(fmt.Errorf("doppler API %s: response has no token", OIDCAuthPath))
	}
	return res.Token, w.refreshTime(res.ExpiresAt), nil
}

// refreshTime returns when a token expiring at expiresAt is replaced: a
// minute before expiry, or after half its remaining lifetime when that is
// shorter. An absent or unreadable expiry returns zero, so the token is kept
// until the API rejects it.
func (w *identityExchange) refreshTime(expiresAt string) time.Time {
	if expiresAt == "" {
		return time.Time{}
	}
	exp, err := time.Parse(time.RFC3339Nano, expiresAt)
	if err != nil {
		return time.Time{}
	}
	now := w.now()
	margin := exp.Sub(now) / 2
	if margin > maxRefreshMargin {
		margin = maxRefreshMargin
	}
	if margin < 0 {
		margin = 0
	}
	return exp.Add(-margin)
}

// classifyExchange gives a failed exchange its error kind (ADR 046): a
// rejected OIDC token or identity (401) is Unauthenticated, a refusal (403)
// Forbidden, rate limits and server errors as for any request. Anything else,
// including a token file that cannot be read, stays unclassified.
func classifyExchange(err error) error {
	var apiErr *APIError
	if !errors.As(err, &apiErr) {
		return err
	}
	switch apiErr.StatusCode {
	case http.StatusUnauthorized:
		return llx.Unauthenticated(&exchangeError{err})
	case http.StatusForbidden:
		return llx.Forbidden(&exchangeError{err})
	case http.StatusTooManyRequests:
		return Classify(err)
	}
	if apiErr.StatusCode >= 500 {
		return Classify(err)
	}
	// Any other answer (an unknown identity, a malformed request) is not a
	// missing object a field reads, so it stays unclassified.
	return &exchangeError{err}
}

// exchangeError marks a failed token exchange so that Classify leaves it
// alone.
type exchangeError struct {
	err error
}

func (e *exchangeError) Error() string {
	return "doppler: exchange the identity token for a service account token: " + e.err.Error()
}

func (e *exchangeError) Unwrap() error { return e.err }

// send performs one request. bearer is sent as the Authorization header when
// set; body is sent as JSON when set. A non-2xx answer returns an *APIError.
func (c *DopplerConnection) send(ctx context.Context, method, path, u, bearer string, body []byte) ([]byte, error) {
	var reader io.Reader
	if body != nil {
		reader = bytes.NewReader(body)
	}
	req, err := http.NewRequestWithContext(ctx, method, u, reader)
	if err != nil {
		return nil, err
	}
	if bearer != "" {
		req.Header.Set("Authorization", "Bearer "+bearer)
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	req.Header.Set("Accept", "application/json")

	resp, err := c.client.Do(req)
	if err != nil {
		return nil, plugin.ClassifyTransport(fmt.Errorf("doppler API %s: %w", path, err))
	}
	defer resp.Body.Close()

	respBody, err := io.ReadAll(io.LimitReader(resp.Body, maxResponseBytes))
	if err != nil {
		return nil, fmt.Errorf("doppler API %s: read response: %w", path, err)
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		apiErr := &APIError{
			StatusCode: resp.StatusCode,
			Path:       path,
			RetryAfter: parseRetryAfter(resp.Header.Get("Retry-After")),
		}
		var envelope struct {
			Messages []string `json:"messages"`
		}
		if json.Unmarshal(respBody, &envelope) == nil {
			apiErr.Messages = envelope.Messages
		}
		return nil, apiErr
	}
	return respBody, nil
}

// sameToken compares two tokens in constant time.
func sameToken(a, b string) bool {
	return subtle.ConstantTimeCompare([]byte(a), []byte(b)) == 1
}
