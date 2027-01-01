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

// DomRobot result codes (https://www.inwx.de/en/help/apidoc, chapter 4).
const (
	CodeAuthenticationError        = 2200
	CodeAuthorizationError         = 2201
	CodeObjectDoesNotExist         = 2303
	CodeCommandFailedClosing       = 2500
	CodeAuthenticationErrorClosing = 2501
	CodeSessionLimitExceeded       = 2502
)

// RPCError is a DomRobot answer with an error result code (2xxx).
type RPCError struct {
	Method     string
	Code       int
	Msg        string
	ReasonCode string
	Reason     string
}

func (e *RPCError) Error() string {
	msg := fmt.Sprintf("inwx %s failed with code %d: %s", e.Method, e.Code, e.Msg)
	if e.Reason != "" {
		msg += " (" + e.Reason + ")"
	}
	return msg
}

// HTTPError is a non-2xx HTTP status in front of the JSON-RPC layer.
type HTTPError struct {
	Status int
	Method string
}

func (e *HTTPError) Error() string {
	return fmt.Sprintf("inwx %s request failed with HTTP status %d: %s", e.Method, e.Status, http.StatusText(e.Status))
}

// ClassifyError wraps a DomRobot failure in the error kind the answer
// supports (ADR 046). An authentication error means the session is gone, so
// every later call on the asset fails the same way: Unauthenticated with
// asset scope. An authorization error is Forbidden, a missing object is
// NotFound, the session limit is TooManyRequests, and a server that closes
// the connection or answers 503 is Unavailable. Anything else, including
// parameter errors and transport failures, is returned unchanged, because an
// unclassified error is better than a wrong kind. That includes 2002
// (command use error), which the API also answers for a call without a
// session, because it covers other misuse too.
func ClassifyError(err error) error {
	if err == nil {
		return nil
	}
	var rpcErr *RPCError
	if errors.As(err, &rpcErr) {
		switch rpcErr.Code {
		case CodeAuthenticationError, CodeAuthenticationErrorClosing:
			return llx.Unauthenticated(err, llx.WithScope(llx.ErrorScope_ERROR_SCOPE_ASSET, ""))
		case CodeAuthorizationError:
			return llx.Forbidden(err)
		case CodeObjectDoesNotExist:
			return llx.NotFound(err)
		case CodeSessionLimitExceeded:
			return llx.TooManyRequests(err)
		case CodeCommandFailedClosing:
			return llx.Unavailable(err)
		}
		return err
	}
	var httpErr *HTTPError
	if errors.As(err, &httpErr) {
		switch {
		case httpErr.Status == http.StatusUnauthorized:
			return llx.Unauthenticated(err, llx.WithScope(llx.ErrorScope_ERROR_SCOPE_ASSET, ""))
		case httpErr.Status == http.StatusForbidden:
			return llx.Forbidden(err)
		case httpErr.Status == http.StatusTooManyRequests:
			return llx.TooManyRequests(err)
		case httpErr.Status >= 500:
			return plugin.ClassifyHTTPStatus(err, httpErr.Status, nil)
		}
	}
	return plugin.ClassifyTransport(err)
}

// IsObjectNotFound reports whether err is the DomRobot "object does not
// exist" answer, for example nameserver.info on a domain without a zone at
// INWX.
func IsObjectNotFound(err error) bool {
	var rpcErr *RPCError
	return errors.As(err, &rpcErr) && rpcErr.Code == CodeObjectDoesNotExist
}

// IsAuthorizationError reports whether err is the DomRobot "authorization
// error" answer, for example account.list on an account that is not a main
// account.
func IsAuthorizationError(err error) bool {
	var rpcErr *RPCError
	return errors.As(err, &rpcErr) && rpcErr.Code == CodeAuthorizationError
}
