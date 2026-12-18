// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package connection

import (
	"errors"
	"fmt"

	"github.com/weaviate/weaviate-go-client/v6"
)

// APIError is an HTTP status the server answered a request with, other than
// the one the request expects. Requests made through the Go client and
// requests the provider makes itself both report a refusal as this type, so a
// caller classifies a 401, 403 or 404 the same way whichever path read it.
//
// A request that never got a status, such as a refused connection or a
// timeout, is not an APIError.
type APIError struct {
	StatusCode int
	// Body is the response body as the server sent it.
	Body string
	// Err is the error the Go client returned, or nil when the provider made
	// the request itself.
	Err error
}

func (e *APIError) Error() string {
	return fmt.Sprintf("status code: %d, error: %s", e.StatusCode, e.Body)
}

func (e *APIError) Unwrap() error {
	return e.Err
}

// clientError turns an HTTP status error from the Go client into an APIError
// that still wraps it. Every other error is returned unchanged.
func clientError(err error) error {
	if err == nil {
		return nil
	}
	if he, ok := errors.AsType[*weaviate.HTTPError](err); ok {
		return &APIError{StatusCode: he.Code, Body: he.Body, Err: err}
	}
	return err
}
