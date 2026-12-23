// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"net/http"

	"github.com/ctreminiom/go-atlassian/v2/pkg/infra/models"
	"go.mondoo.com/mql/llx"
)

// classifyAtlassianError maps a failed Atlassian API call to its ADR 046 kind
// by the status the API answered with. The SDK's own error does not name the
// status of a 403 or a 429. An error without a response, such as a transport
// failure, is returned unchanged.
func classifyAtlassianError(err error, resp *models.ResponseScheme) error {
	if err == nil || resp == nil {
		return err
	}
	switch {
	case resp.Code == http.StatusUnauthorized:
		return llx.Unauthenticated(err)
	case resp.Code == http.StatusForbidden:
		return llx.Forbidden(err)
	case resp.Code == http.StatusGone:
		return llx.Gone(err)
	case resp.Code == http.StatusTooManyRequests:
		return llx.TooManyRequests(err)
	case resp.Code >= http.StatusInternalServerError:
		return llx.Unavailable(err)
	}
	return err
}
