// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package connection

import (
	"errors"
	"fmt"
	"net/http"

	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
)

// ReadPermission is the Personal Access Token scope every read of this
// provider needs.
const ReadPermission = "domains.domain:read"

// domainsAPIAccessNote explains the eligibility refusal. GoDaddy only grants
// production Domains API access to accounts that meet its requirements (for
// example a minimum number of domains or a qualifying plan); a valid key on
// another account is refused with 403 on every domain endpoint.
const domainsAPIAccessNote = "GoDaddy grants production Domains API access only to accounts that meet its access requirements; check the account's eligibility"

// isEligibilityRefusal reports whether a 403 says the account is not eligible
// for the API, as opposed to the credential lacking a scope.
func isEligibilityRefusal(code string) bool {
	switch code {
	case "ACCESS_DENIED", "ACCOUNT_NOT_ELIGIBLE":
		return true
	}
	return false
}

// ClassifyError wraps a GoDaddy API failure in the error kind the answer
// supports (ADR 046). 401 is Unauthenticated and applies to the whole asset,
// since every later call with the same credential fails the same way. 403 is
// a refusal, Forbidden either way: an ineligible account carries the Domains
// API access note, and any other 403 names the scope the call needs. 429 is
// TooManyRequests with the server's retry hint, and a 503 is Unavailable.
// Anything else, including transport failures, is returned unchanged, because
// an unclassified error is better than a wrong kind.
func ClassifyError(err error) error {
	var apiErr *APIError
	if err == nil || !errors.As(err, &apiErr) {
		return err
	}
	switch {
	case apiErr.Status == http.StatusUnauthorized:
		return llx.Unauthenticated(err, llx.WithScope(llx.ErrorScope_ERROR_SCOPE_ASSET, ""))
	case apiErr.Status == http.StatusForbidden && isEligibilityRefusal(apiErr.Code):
		return llx.Forbidden(fmt.Errorf("%w (%s)", err, domainsAPIAccessNote))
	case apiErr.Status == http.StatusForbidden:
		return llx.Forbidden(err, llx.WithPermissions(ReadPermission))
	case apiErr.Status == http.StatusTooManyRequests:
		var opts []llx.ErrorOption
		if apiErr.RetryAfter > 0 {
			opts = append(opts, llx.WithRetryAfter(apiErr.RetryAfter))
		}
		return llx.TooManyRequests(err, opts...)
	case apiErr.Status >= 500:
		return plugin.ClassifyHTTPStatus(err, apiErr.Status, nil)
	}
	return err
}

// IsNotFound reports whether err is a 404 from the API.
func IsNotFound(err error) bool {
	var apiErr *APIError
	return errors.As(err, &apiErr) && apiErr.Status == http.StatusNotFound
}
