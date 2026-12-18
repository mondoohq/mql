// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"errors"
	"net/http"

	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/mistral/internal/mistralai"
)

// refusal classifies a request Mistral refused (ADR 046). A 401 is an API key
// Mistral did not accept, a 403 a key that may not read what was asked for.
// Any other error is returned unchanged.
func refusal(err error) error {
	apiErr, ok := errors.AsType[*mistralai.APIError](err)
	if !ok {
		return err
	}
	switch apiErr.StatusCode {
	case http.StatusUnauthorized:
		return llx.Unauthenticated(err)
	case http.StatusForbidden:
		return llx.Forbidden(err)
	}
	return err
}

// refusedList is what a list accessor returns for a failed request. v13 read a
// 401 or 403 as an empty list, which let a check over the list pass on a
// workspace the key could not read; with StructuredErrors it is a classified
// error.
func refusedList(err error) ([]any, error) {
	if !plugin.StructuredErrors() && mistralai.IsAccessDenied(err) {
		return []any{}, nil
	}
	return nil, refusal(err)
}
