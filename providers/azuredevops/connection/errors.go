// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package connection

import (
	"errors"
	"net"
	"net/http"
	"syscall"

	"github.com/Azure/azure-sdk-for-go/sdk/azidentity"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
)

// Classify gives a failed Azure DevOps call its error kind (ADR 046). A 404
// stays unclassified: Azure DevOps answers it both for a thing that does not
// exist and for one the principal cannot see. A 401 is not scoped to the
// asset, since Azure DevOps also answers it for a single project the
// credential may not read.
func Classify(err error) error {
	if err == nil || llx.KindOf(err) != llx.ErrorKind_ERROR_KIND_UNSPECIFIED {
		return err
	}

	var apiErr *APIError
	if errors.As(err, &apiErr) {
		if apiErr.Status == http.StatusNotFound {
			return err
		}
		var opts []llx.ErrorOption
		if apiErr.RetryAfter > 0 {
			opts = append(opts, llx.WithRetryAfter(apiErr.RetryAfter))
		}
		return plugin.ClassifyHTTPStatus(err, apiErr.Status, nil, opts...)
	}

	// Entra answers 400 (unknown client or tenant) or 401 (wrong secret) when
	// it does not accept the service principal. No call works without a token.
	var authErr *azidentity.AuthenticationFailedError
	if errors.As(err, &authErr) {
		if r := authErr.RawResponse; r != nil && (r.StatusCode == http.StatusBadRequest || r.StatusCode == http.StatusUnauthorized) {
			return llx.Unauthenticated(err, llx.WithScope(llx.ErrorScope_ERROR_SCOPE_ASSET, ""))
		}
	}

	var dnsErr *net.DNSError
	if errors.As(err, &dnsErr) || errors.Is(err, syscall.ECONNREFUSED) {
		return llx.Unavailable(err)
	}
	return err
}
