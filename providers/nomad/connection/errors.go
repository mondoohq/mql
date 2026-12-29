// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package connection

import (
	"errors"
	"net/http"
	"strings"

	"github.com/hashicorp/nomad/api"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
)

// The messages Nomad answers with, from nomad/structs/errors.go,
// nomad/acl_endpoint.go and command/agent/http.go.
const (
	msgTokenNotFound    = "ACL token not found"
	msgACLDisabled      = "ACL support disabled"
	msgEnterpriseOnly   = "Nomad Enterprise only endpoint"
	msgPermissionDenied = "Permission denied"
	msgNoLeader         = "No cluster leader"
)

// statusError returns the status code and body of an HTTP error of the Nomad
// API, and false for any other error, such as a failed connection.
func statusError(err error) (int, string, bool) {
	var respErr api.UnexpectedResponseError
	if errors.As(err, &respErr) && respErr.HasStatusCode() {
		return respErr.StatusCode(), respErr.Body(), true
	}
	var respErrPtr *api.UnexpectedResponseError
	if errors.As(err, &respErrPtr) && respErrPtr != nil && respErrPtr.HasStatusCode() {
		return respErrPtr.StatusCode(), respErrPtr.Body(), true
	}
	return 0, "", false
}

// IsACLDisabled reports whether Nomad refused an ACL call because the cluster
// does not enforce ACLs.
func IsACLDisabled(err error) bool {
	code, body, ok := statusError(err)
	return ok && code == http.StatusBadRequest && strings.Contains(body, msgACLDisabled)
}

// IsEnterpriseOnly reports whether the endpoint exists only in Nomad
// Enterprise and the cluster runs Nomad Community Edition.
func IsEnterpriseOnly(err error) bool {
	code, body, ok := statusError(err)
	return ok && code == http.StatusNotImplemented && strings.Contains(body, msgEnterpriseOnly)
}

// IsNotFound reports whether Nomad answered 404.
func IsNotFound(err error) bool {
	code, _, ok := statusError(err)
	return ok && code == http.StatusNotFound
}

// Classify wraps an error of the Nomad API in the error kind of ADR 046. An
// error it cannot place, such as a transport error, is returned as is.
//
// Nomad answers 403 both for an unknown token and for a token that lacks a
// capability; the body tells the two apart.
func Classify(err error, opts ...llx.ErrorOption) error {
	if err == nil {
		return nil
	}
	code, body, ok := statusError(err)
	if !ok {
		return err
	}
	switch {
	case code == http.StatusForbidden && strings.Contains(body, msgTokenNotFound):
		return llx.Unauthenticated(err, opts...)
	case code == http.StatusUnauthorized:
		return llx.Unauthenticated(err, opts...)
	case code == http.StatusForbidden:
		return llx.Forbidden(err, opts...)
	case IsACLDisabled(err), IsEnterpriseOnly(err):
		return llx.NotApplicable(err, opts...)
	case code == http.StatusTooManyRequests:
		return llx.TooManyRequests(err, opts...)
	case code == http.StatusInternalServerError && strings.Contains(body, msgNoLeader):
		// The cluster cannot serve the call until it elects a leader.
		return llx.Unavailable(err, opts...)
	case code >= 500:
		return plugin.ClassifyHTTPStatus(err, code, nil, opts...)
	}
	return err
}
