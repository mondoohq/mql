// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"errors"
	"net/http"
	"strings"

	"go.mondoo.com/mql/llx"
)

// codeError is implemented by the SDK's go-openapi default error responses,
// exposing the HTTP status code.
type codeError interface{ Code() int }

// statusCode returns the HTTP status of an SDK error, or 0 for an error without
// one (a transport failure, a body the SDK cannot decode).
func statusCode(err error) int {
	var ce codeError
	if errors.As(err, &ce) {
		return ce.Code()
	}
	return 0
}

// isServiceUnavailable reports whether an SDK error has one of the shapes HCP
// answers with when a product is not available or entitled for an organization
// or project. A refused call has the same shapes, so the answer does not mean
// that there is nothing to list. The shapes seen from live HCP APIs are:
//   - a 404 (no such resource, e.g. a project with no Packer registry)
//   - a 403 (not entitled, e.g. a Waypoint namespace that is not activated)
//   - an error body the generated client cannot decode, which surfaces as a
//     go-openapi consumer error rather than a typed response (seen from Consul
//     Dedicated, which is winding down, on organizations without it enabled)
//
// Without structured errors the callers degrade to an empty or null result on
// it. With structured errors they return classifyServiceError.
func isServiceUnavailable(err error) bool {
	if err == nil {
		return false
	}
	if code := statusCode(err); code != 0 {
		return code == http.StatusNotFound || code == http.StatusForbidden
	}
	msg := err.Error()
	return strings.Contains(msg, "GrpcGatewayRuntimeError") ||
		strings.Contains(msg, "is not supported by the TextConsumer")
}

// saysNotActivated reports whether the API's message names a product that is
// not turned on, rather than a permission the caller lacks.
func saysNotActivated(err error) bool {
	msg := strings.ToLower(err.Error())
	return strings.Contains(msg, "not activated") ||
		strings.Contains(msg, "not been activated") ||
		strings.Contains(msg, "not enabled")
}

// classifyServiceError gives a failed product call the kind the answer supports.
// A 403 that names a product that is not turned on is NotApplicable, every
// other status has the kind classifyError gives it. A body the SDK cannot
// decode carries neither status nor message, so it is returned as is.
func classifyServiceError(err error) error {
	if statusCode(err) == http.StatusForbidden && saysNotActivated(err) {
		return llx.NotApplicable(err)
	}
	return classifyError(err)
}
