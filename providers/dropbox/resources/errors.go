// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"errors"
	"time"

	"github.com/dropbox/dropbox-sdk-go-unofficial/v6/dropbox/auth"
	"go.mondoo.com/mql/llx"
)

// classifyDropboxError maps a refused Dropbox API call to its ADR 046 kind.
// scope is the OAuth scope the route needs; it is attached to a refusal caused
// by a token that lacks it. Errors Dropbox did not answer with a recognized
// refusal (transport failures, route-specific 409 errors, bad requests) are
// returned unchanged.
func classifyDropboxError(err error, scope string) error {
	if err == nil {
		return nil
	}

	var authErr auth.AuthAPIError
	if errors.As(err, &authErr) {
		tag := ""
		if authErr.AuthError != nil {
			tag = authErr.AuthError.Tag
		}
		switch tag {
		case auth.AuthErrorMissingScope:
			return llx.Forbidden(err, llx.WithPermissions(scope))
		case auth.AuthErrorRouteAccessDenied:
			// The route is not open to this app or team, for example a preview
			// endpoint the team has not been enabled for.
			return llx.NotApplicable(err)
		case auth.AuthErrorUserSuspended:
			return llx.Forbidden(err)
		default:
			return llx.Unauthenticated(err)
		}
	}

	var accessErr auth.AccessAPIError
	if errors.As(err, &accessErr) {
		if accessErr.AccessError != nil && accessErr.AccessError.Tag == auth.AccessErrorInvalidAccountType {
			// The team's account type (plan) cannot use this endpoint.
			return llx.NotApplicable(err)
		}
		return llx.Forbidden(err)
	}

	var rateErr auth.RateLimitAPIError
	if errors.As(err, &rateErr) {
		if rateErr.RateLimitError != nil && rateErr.RateLimitError.RetryAfter > 0 {
			return llx.TooManyRequests(err, llx.WithRetryAfter(time.Duration(rateErr.RateLimitError.RetryAfter)*time.Second))
		}
		return llx.TooManyRequests(err)
	}

	var serverErr auth.ServerError
	if errors.As(err, &serverErr) {
		return llx.Unavailable(err)
	}

	return err
}
