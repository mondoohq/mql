// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package connection

import (
	"errors"
	"fmt"
	"net/http"

	"go.mondoo.com/mql/llx"
)

// Namecheap error numbers this provider tells apart. Every other number is
// left unclassified. Sources: the global error codes at
// https://www.namecheap.com/support/api/error-codes/ and the per-command
// tables at https://www.namecheap.com/support/api/methods/.
const (
	// errAPIUserMissing is "Parameter APIUser is missing".
	errAPIUserMissing = 1010101
	// errAPIKeyMissing and errAPIKeyInvalid are "Parameter APIKey is missing".
	// The API answers a wrong key, or a key of an account without API access,
	// with 1011102 and the text "API Key is invalid or API access has not been
	// enabled".
	errAPIKeyMissing = 1010102
	errAPIKeyInvalid = 1011102
	// errRequestIPInvalid is "Parameter RequestIP is invalid": the ClientIp
	// is not on the API user's whitelist.
	errRequestIPInvalid = 1011150
	// errRequestIPLocked is "Parameter RequestIP is disabled or locked".
	errRequestIPLocked = 1017150
	// errAccessDenied is "Access denied" on a domain command.
	errAccessDenied = 4011103
	// errDomainNotFound is "Domain not found".
	errDomainNotFound = 2019166
)

// serverErrorNumbers are the API's "unknown exception" and upstream registry
// errors: the target failed, not the request.
var serverErrorNumbers = map[int]bool{
	3031510: true, // Error response from Enom
	3050900: true, // Unknown error from Enom
	5019169: true, // Unknown exceptions (domains.getInfo)
	5050169: true, // Unknown exceptions (domains.getList)
	5050900: true, // Unhandled exceptions
}

// whitelistNote explains the IP refusal, the most common setup mistake.
const whitelistNote = "add the --client-ip address to the whitelisted IPs under Profile > Tools > Namecheap API Access, and make sure the calls come from that address"

// ClassifyError wraps a Namecheap failure in the error kind the answer
// supports (ADR 046). A rejected API user or key is Unauthenticated, and a
// client IP that is not whitelisted is Forbidden; both apply to the whole
// asset, since every later call fails the same way. Access denied on a domain
// is Forbidden, "domain not found" is NotFound, the API's unknown-exception
// numbers and HTTP 5xx are Unavailable, and a rate-limited answer (HTTP 405
// or 429) is TooManyRequests. Anything else, including transport failures, is
// returned unchanged, because an unclassified error is better than a wrong
// kind.
func ClassifyError(err error) error {
	var apiErr *APIError
	if err == nil || !errors.As(err, &apiErr) {
		return err
	}
	assetScope := llx.WithScope(llx.ErrorScope_ERROR_SCOPE_ASSET, "")
	switch {
	case apiErr.HTTPStatus == http.StatusMethodNotAllowed || apiErr.HTTPStatus == http.StatusTooManyRequests:
		var opts []llx.ErrorOption
		if apiErr.RetryAfter > 0 {
			opts = append(opts, llx.WithRetryAfter(apiErr.RetryAfter))
		}
		return llx.TooManyRequests(err, opts...)
	case apiErr.HTTPStatus == http.StatusUnauthorized:
		return llx.Unauthenticated(err, assetScope)
	case apiErr.HTTPStatus == http.StatusForbidden:
		return llx.Forbidden(err)
	case apiErr.HTTPStatus >= 500:
		return llx.Unavailable(err)
	case apiErr.HTTPStatus != 0:
		return err
	}

	switch {
	case apiErr.Number == errAPIUserMissing || apiErr.Number == errAPIKeyMissing || apiErr.Number == errAPIKeyInvalid:
		return llx.Unauthenticated(err, assetScope)
	case apiErr.Number == errRequestIPInvalid || apiErr.Number == errRequestIPLocked:
		return llx.Forbidden(fmt.Errorf("%w (%s)", err, whitelistNote), assetScope)
	case apiErr.Number == errAccessDenied:
		return llx.Forbidden(err)
	case apiErr.Number == errDomainNotFound:
		return llx.NotFound(err)
	case serverErrorNumbers[apiErr.Number]:
		return llx.Unavailable(err)
	}
	return err
}
