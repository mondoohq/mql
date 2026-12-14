// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package models

import (
	"fmt"
	"time"
)

// APIError is a request the Hub or the Inference Endpoints API answered with an
// HTTP error status. Message is the error text of the JSON body when there was
// one. Code is the Hub's X-Error-Code header, such as GatedRepo or
// RepoNotFound, when it sent one. RetryAfter is the wait the server asked for
// on a 429, zero when it named none.
type APIError struct {
	StatusCode int
	Message    string
	Code       string
	RetryAfter time.Duration
}

func (e *APIError) Error() string {
	if e.Message == "" {
		return fmt.Sprintf("request failed (status: %d)", e.StatusCode)
	}
	return fmt.Sprintf("API error: %s (status: %d)", e.Message, e.StatusCode)
}
