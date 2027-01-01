// Copyright Mondoo, Inc. 2024, 2027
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
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
)

// APIError captures a non-2xx response from the Cloud Controller API or from
// UAA.
type APIError struct {
	StatusCode int
	// Title is the error name of the Cloud Controller, for example
	// CF-NotAuthorized, or the error of UAA, for example invalid_client.
	Title   string
	Message string
	Path    string
	// RetryAfter is the wait the API asked for, or zero.
	RetryAfter time.Duration
}

func (e *APIError) Error() string {
	switch {
	case e.Title != "" && e.Message != "":
		return fmt.Sprintf("cloudfoundry API %s: %d %s (%s)", e.Path, e.StatusCode, e.Title, e.Message)
	case e.Title != "":
		return fmt.Sprintf("cloudfoundry API %s: %d %s", e.Path, e.StatusCode, e.Title)
	}
	return fmt.Sprintf("cloudfoundry API %s: %d", e.Path, e.StatusCode)
}

// IsUnauthenticated reports whether err says that the API did not accept
// the token, or UAA not the client.
func IsUnauthenticated(err error) bool {
	var apiErr *APIError
	return errors.As(err, &apiErr) && apiErr.StatusCode == http.StatusUnauthorized
}

// IsForbidden reports whether err is a refusal for a login the API knows:
// its roles do not include the read.
func IsForbidden(err error) bool {
	var apiErr *APIError
	return errors.As(err, &apiErr) && apiErr.StatusCode == http.StatusForbidden
}

// IsNotFound reports whether err is a 404 response: the object does not
// exist, or the roles of the login do not show it.
func IsNotFound(err error) bool {
	var apiErr *APIError
	return errors.As(err, &apiErr) && apiErr.StatusCode == http.StatusNotFound
}

// IsNotOffered reports whether err says that the foundation does not have
// the part of the API that was asked for: a path the Cloud Controller does
// not know, or a feature that is not enabled.
func IsNotOffered(err error) bool {
	var apiErr *APIError
	if !errors.As(err, &apiErr) {
		return false
	}
	switch {
	case apiErr.StatusCode == http.StatusNotFound && apiErr.Title == "CF-NotFound":
		// An object that is missing is CF-ResourceNotFound.
		return true
	case apiErr.StatusCode == http.StatusBadRequest && strings.HasSuffix(apiErr.Message, "is not enabled"):
		return true
	}
	return false
}

// IsResourceNotFound reports whether err says that the object asked for
// does not exist, or that the roles of the login do not show it.
func IsResourceNotFound(err error) bool {
	var apiErr *APIError
	return errors.As(err, &apiErr) && apiErr.StatusCode == http.StatusNotFound && apiErr.Title == "CF-ResourceNotFound"
}

// Classify wraps a refused API call in the matching error kind and returns
// any other error unchanged. A token the API does not accept fails every
// later call the same way, so it is scoped to the asset.
func Classify(err error) error {
	var apiErr *APIError
	if !errors.As(err, &apiErr) {
		return err
	}
	switch {
	case IsNotOffered(err):
		return llx.NotApplicable(err)
	case apiErr.StatusCode == http.StatusUnauthorized:
		return llx.Unauthenticated(err, llx.WithScope(llx.ErrorScope_ERROR_SCOPE_ASSET, ""))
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

func newAPIError(resp *http.Response, path string, raw []byte) *APIError {
	apiErr := &APIError{StatusCode: resp.StatusCode, Path: path}
	var body struct {
		// Cloud Controller
		Errors []struct {
			Title  string `json:"title"`
			Detail string `json:"detail"`
		} `json:"errors"`
		// UAA
		Error            string `json:"error"`
		ErrorDescription string `json:"error_description"`
	}
	if err := json.Unmarshal(raw, &body); err == nil {
		switch {
		case len(body.Errors) > 0:
			apiErr.Title = body.Errors[0].Title
			apiErr.Message = body.Errors[0].Detail
		case body.Error != "":
			apiErr.Title = body.Error
			apiErr.Message = body.ErrorDescription
		}
	}
	if s := resp.Header.Get("Retry-After"); s != "" {
		if secs, err := strconv.Atoi(strings.TrimSpace(s)); err == nil && secs > 0 {
			apiErr.RetryAfter = time.Duration(secs) * time.Second
		}
	}
	return apiErr
}

// tokenLeeway is how long before its end a fetched token is replaced.
const tokenLeeway = 60 * time.Second

// accessToken returns the token to send: the one the user gave, or one
// fetched from UAA with the client's credentials and renewed before it
// expires.
func (c *CloudfoundryConnection) accessToken(ctx context.Context) (string, error) {
	if c.staticToken != "" {
		return c.staticToken, nil
	}
	c.tokenLock.Lock()
	defer c.tokenLock.Unlock()
	if c.token != "" && time.Now().Before(c.tokenExpires) {
		return c.token, nil
	}

	loginURL, err := c.loginURL(ctx)
	if err != nil {
		return "", err
	}
	form := url.Values{"grant_type": {"client_credentials"}}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, loginURL+"/oauth/token", strings.NewReader(form.Encode()))
	if err != nil {
		return "", err
	}
	req.SetBasicAuth(url.QueryEscape(c.clientID), url.QueryEscape(c.clientSecret))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")
	resp, err := c.client.Do(req)
	if err != nil {
		return "", fmt.Errorf("cloudfoundry login /oauth/token: %w", err)
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return "", fmt.Errorf("cloudfoundry login /oauth/token: read response: %w", err)
	}
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		return "", newAPIError(resp, "/oauth/token", raw)
	}
	var tok struct {
		AccessToken string `json:"access_token"`
		ExpiresIn   int64  `json:"expires_in"`
	}
	if err := json.Unmarshal(raw, &tok); err != nil || tok.AccessToken == "" {
		return "", llx.MalformedData(errors.New("cloudfoundry login /oauth/token: the response has no access token"))
	}
	c.token = tok.AccessToken
	c.tokenExpires = time.Now().Add(time.Duration(tok.ExpiresIn)*time.Second - tokenLeeway)
	return c.token, nil
}

// loginURL reads from the API's root document where logins go.
func (c *CloudfoundryConnection) loginURL(ctx context.Context) (string, error) {
	var root struct {
		Links struct {
			Login *struct {
				Href string `json:"href"`
			} `json:"login"`
			UAA *struct {
				Href string `json:"href"`
			} `json:"uaa"`
		} `json:"links"`
	}
	raw, err := c.request(ctx, "/", nil, "")
	if err != nil {
		return "", err
	}
	if err := json.Unmarshal(raw, &root); err != nil {
		return "", llx.MalformedData(fmt.Errorf("cloudfoundry API /: decode response: %w", err))
	}
	href := ""
	switch {
	case root.Links.Login != nil && root.Links.Login.Href != "":
		href = root.Links.Login.Href
	case root.Links.UAA != nil && root.Links.UAA.Href != "":
		href = root.Links.UAA.Href
	}
	href = strings.TrimRight(href, "/")
	if !strings.HasPrefix(href, "https://") {
		return "", errors.New("the Cloud Foundry API names no https login server, so a UAA client cannot log in; use an access token")
	}
	return href, nil
}

// Get performs a GET against the API and decodes the JSON body into out.
func (c *CloudfoundryConnection) Get(ctx context.Context, path string, query url.Values, out any) error {
	token, err := c.accessToken(ctx)
	if err != nil {
		return err
	}
	raw, err := c.request(ctx, path, query, token)
	if err != nil {
		return err
	}
	if out == nil {
		return nil
	}
	if err := json.Unmarshal(raw, out); err != nil {
		return llx.MalformedData(fmt.Errorf("cloudfoundry API %s: decode response: %w", path, err))
	}
	return nil
}

// GetRoot reads the API's root document, which needs no login.
func (c *CloudfoundryConnection) GetRoot(ctx context.Context, out any) error {
	raw, err := c.request(ctx, "/", nil, "")
	if err != nil {
		return err
	}
	if err := json.Unmarshal(raw, out); err != nil {
		return llx.MalformedData(fmt.Errorf("cloudfoundry API /: decode response: %w", err))
	}
	return nil
}

func (c *CloudfoundryConnection) request(ctx context.Context, path string, query url.Values, token string) ([]byte, error) {
	u := c.apiRoot + path
	if len(query) > 0 {
		u += "?" + query.Encode()
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/json")
	if token != "" {
		req.Header.Set("Authorization", "bearer "+token)
	}
	resp, err := c.client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("cloudfoundry API %s: %w", path, err)
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 1<<30))
	if err != nil {
		return nil, fmt.Errorf("cloudfoundry API %s: read response: %w", path, err)
	}
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		return nil, newAPIError(resp, path, raw)
	}
	return raw, nil
}

// pageSize is the number of records asked for per page.
const pageSize = 500

// maxPages stops a walk that a server never ends.
const maxPages = 100000

// GetPaged reads every page of a list and returns its records.
func GetPaged[T any](ctx context.Context, c *CloudfoundryConnection, path string, query url.Values) ([]T, error) {
	return getPaged[T](ctx, c, path, query, pageSize)
}

func getPaged[T any](ctx context.Context, c *CloudfoundryConnection, path string, query url.Values, perPage int) ([]T, error) {
	q := url.Values{}
	for k, v := range query {
		q[k] = v
	}
	q.Set("per_page", strconv.Itoa(perPage))

	var out []T
	for page := 1; page <= maxPages; page++ {
		q.Set("page", strconv.Itoa(page))
		var res struct {
			Pagination struct {
				TotalPages int `json:"total_pages"`
				Next       *struct {
					Href string `json:"href"`
				} `json:"next"`
			} `json:"pagination"`
			Resources []T `json:"resources"`
		}
		if err := c.Get(ctx, path, q, &res); err != nil {
			return nil, err
		}
		out = append(out, res.Resources...)
		// The link only says that there is a next page: the page number
		// is counted here, since the link's host is the API's own view of
		// its address.
		if res.Pagination.Next == nil || res.Pagination.Next.Href == "" || len(res.Resources) == 0 {
			return out, nil
		}
	}
	return nil, fmt.Errorf("cloudfoundry API %s: more than %d pages", path, maxPages)
}
