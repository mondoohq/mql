// Copyright Mondoo, Inc. 2024, 2027
// SPDX-License-Identifier: BUSL-1.1

package connection

import (
	"errors"
	"net/http"
	"strings"

	"github.com/ovh/go-ovh/ovh"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
)

// apiErrorOf extracts the API's answer from an SDK error. A transport failure
// (DNS, TLS, a dropped connection, a cancelled context) never produces an
// ovh.APIError, so it reports false and is never mistaken for an answer the
// server gave.
func apiErrorOf(err error) (*ovh.APIError, bool) {
	if err == nil {
		return nil, false
	}
	var ptr *ovh.APIError
	if errors.As(err, &ptr) && ptr != nil && ptr.Code != 0 {
		return ptr, true
	}
	var val ovh.APIError
	if errors.As(err, &val) && val.Code != 0 {
		return &val, true
	}
	return nil, false
}

// StatusCode returns the HTTP status of an API error, or 0 when err is not an
// answer from the API.
func StatusCode(err error) int {
	if e, ok := apiErrorOf(err); ok {
		return e.Code
	}
	return 0
}

// IsNotFound reports whether the API answered 404.
func IsNotFound(err error) bool {
	return StatusCode(err) == http.StatusNotFound
}

// IsForbidden reports whether the API refused the call (401 or 403).
func IsForbidden(err error) bool {
	code := StatusCode(err)
	return code == http.StatusUnauthorized || code == http.StatusForbidden
}

// IsBadRequest reports whether the API answered 400. Region-scoped calls
// answer 400 for a region where the service is not offered.
func IsBadRequest(err error) bool {
	return StatusCode(err) == http.StatusBadRequest
}

// missingActions returns the IAM actions the API named as missing in a
// refusal, if any.
func missingActions(e *ovh.APIError) []string {
	var res []string
	for _, key := range []string{"unauthorizedActionsByIAM", "unauthorizedActionsByAuthentication"} {
		v := e.Details[key]
		if v == "" {
			continue
		}
		for _, a := range strings.Split(v, ",") {
			if a = strings.TrimSpace(a); a != "" {
				res = append(res, a)
			}
		}
	}
	return res
}

// Classify wraps a failed API read in the error kind the server's answer
// supports (ADR 046): 401 is Unauthenticated, 403 is Forbidden (naming the
// IAM actions the API reported as missing, or the action the caller passes),
// 429 is TooManyRequests and a 503 is Unavailable. Anything else, including
// every transport failure and 404, is returned as is: the caller knows
// whether a 404 means "absent" or "could not answer".
func Classify(err error, action string) error {
	e, ok := apiErrorOf(err)
	if !ok {
		return err
	}
	switch {
	case e.Code == http.StatusUnauthorized:
		return llx.Unauthenticated(err)
	case e.Code == http.StatusForbidden:
		perms := missingActions(e)
		if len(perms) == 0 && action != "" {
			perms = []string{action}
		}
		if len(perms) == 0 {
			return llx.Forbidden(err)
		}
		return llx.Forbidden(err, llx.WithPermissions(perms...))
	case e.Code == http.StatusTooManyRequests:
		return llx.TooManyRequests(err)
	case e.Code >= 500:
		return plugin.ClassifyHTTPStatus(err, e.Code, nil)
	}
	return err
}

// IsTransient reports whether err may go away on its own: a failure with no
// answer from the API (transport error, cancelled context), 429 or a 5xx.
// A refusal, a 404 or a 400 is an answer and stays the same on a retry.
func IsTransient(err error) bool {
	if err == nil {
		return false
	}
	code := StatusCode(err)
	return code == 0 || code == http.StatusTooManyRequests || code >= 500
}
