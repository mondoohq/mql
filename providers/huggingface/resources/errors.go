// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"errors"

	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	hfmodels "go.mondoo.com/mql/providers/huggingface/internal/huggingface-hub-go/models"
)

// hfAPIError extracts the answer the Hub gave. A transport failure (DNS, TLS,
// a dropped connection, a cancelled context) never produces one, so it reports
// false and is never mistaken for a refusal.
func hfAPIError(err error) (*hfmodels.APIError, bool) {
	var apiErr *hfmodels.APIError
	if err == nil || !errors.As(err, &apiErr) || apiErr == nil {
		return nil, false
	}
	return apiErr, true
}

func hasStatus(err error, codes ...int) bool {
	apiErr, ok := hfAPIError(err)
	if !ok {
		return false
	}
	for _, c := range codes {
		if apiErr.StatusCode == c {
			return true
		}
	}
	return false
}

// isAccessDenied reports whether the Hub refused the credential: 401 when it
// is missing or invalid, or when the repository is private and no token was
// sent; 403 when the token lacks the right or the account the role.
func isAccessDenied(err error) bool {
	return hasStatus(err, 401, 403)
}

func isNotFound(err error) bool {
	return hasStatus(err, 404)
}

// keepLegacyRefusal reports whether a refused read keeps the answer it gave in
// v13, an empty list or a null, instead of returning the refusal as an error.
// That holds through v14 unless the scan turns on structured errors (ADR 046
// §9).
func keepLegacyRefusal(err error) bool {
	return !plugin.StructuredErrors() && isAccessDenied(err)
}

// classifyHFError wraps a failed Hub read in the error kind the answer
// supports (ADR 046): 401 is Unauthenticated, 403 is Forbidden, 429 is
// TooManyRequests with the server's wait hint, and a 5xx is Unavailable.
// Anything else, including every transport failure, is returned as is,
// because an unclassified error is better than a wrong kind.
func classifyHFError(err error) error {
	apiErr, ok := hfAPIError(err)
	if !ok {
		return err
	}
	switch {
	case apiErr.StatusCode == 401:
		return llx.Unauthenticated(err)
	case apiErr.StatusCode == 403:
		return llx.Forbidden(err)
	case apiErr.StatusCode == 429:
		var opts []llx.ErrorOption
		if apiErr.RetryAfter > 0 {
			opts = append(opts, llx.WithRetryAfter(apiErr.RetryAfter))
		}
		return llx.TooManyRequests(err, opts...)
	case apiErr.StatusCode >= 500:
		return llx.Unavailable(err)
	}
	return err
}
