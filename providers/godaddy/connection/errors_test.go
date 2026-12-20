// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package connection

import (
	"context"
	"net/url"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/llx"
)

func TestUnauthenticatedCoversTheAsset(t *testing.T) {
	err := ClassifyError(&APIError{Status: 401, Path: "/v1/domains"})
	var e *llx.Error
	require.ErrorAs(t, err, &e)
	assert.Equal(t, llx.ErrorScope_ERROR_SCOPE_ASSET, e.Scope)
}

func TestForbidden(t *testing.T) {
	t.Run("an ineligible account names the Domains API requirement", func(t *testing.T) {
		// Synthetic: from https://community.traefik.io/t/goddady-api-for-letsencrypt-dnschallenge-not-working-for-accounts-with-less-than-50-domains/22655 (body GoDaddy returned to accounts below the threshold)
		err := ClassifyError(&APIError{Status: 403, Code: "ACCESS_DENIED", Message: "Authenticated user is not allowed access", Path: "/v1/domains"})
		assert.Equal(t, llx.ErrorKind_ERROR_KIND_FORBIDDEN, llx.KindOf(err))
		assert.Contains(t, err.Error(), "ACCESS_DENIED")
		assert.Contains(t, err.Error(), "access requirements")
		var e *llx.Error
		require.ErrorAs(t, err, &e)
		assert.Empty(t, e.Permissions, "eligibility is not a missing scope")
	})

	t.Run("ACCOUNT_NOT_ELIGIBLE is the same refusal", func(t *testing.T) {
		// Synthetic: from https://developer.godaddy.com/en/docs/api-users/auth ("a code like ACCOUNT_NOT_ELIGIBLE")
		err := ClassifyError(&APIError{Status: 403, Code: "ACCOUNT_NOT_ELIGIBLE", Path: "/v1/domains"})
		assert.Contains(t, err.Error(), "access requirements")
	})

	t.Run("any other 403 is a missing scope", func(t *testing.T) {
		// Synthetic: from https://developer.godaddy.com/en/docs/api-users/quickstart (scope issues return UNABLE_TO_AUTHENTICATE)
		err := ClassifyError(&APIError{Status: 403, Code: "UNABLE_TO_AUTHENTICATE", Path: "/v1/domains"})
		assert.Equal(t, llx.ErrorKind_ERROR_KIND_FORBIDDEN, llx.KindOf(err))
		assert.NotContains(t, err.Error(), "access requirements")
		var e *llx.Error
		require.ErrorAs(t, err, &e)
		assert.Equal(t, []string{ReadPermission}, e.Permissions)
	})
}

func TestClassifyErrorLeavesTransportErrorsAlone(t *testing.T) {
	err := &url.Error{Op: "Get", URL: "https://api.godaddy.com", Err: context.DeadlineExceeded}
	assert.Same(t, error(err), ClassifyError(err))
	assert.Equal(t, llx.ErrorKind_ERROR_KIND_UNSPECIFIED, llx.KindOf(ClassifyError(err)))
	assert.False(t, IsNotFound(err))
}

func TestIsNotFound(t *testing.T) {
	assert.True(t, IsNotFound(&APIError{Status: 404}))
	assert.False(t, IsNotFound(&APIError{Status: 403}))
}
