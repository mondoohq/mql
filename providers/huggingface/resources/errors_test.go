// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"context"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	hfmodels "go.mondoo.com/mql/providers/huggingface/internal/huggingface-hub-go/models"
)

func setStructuredErrors(t *testing.T, on bool) {
	t.Helper()
	if on {
		plugin.ReadFeatures([]byte(mql.Features{byte(mql.StructuredErrors)}))
	} else {
		plugin.ReadFeatures([]byte(mql.Features{byte(mql.ResourceContext)}))
	}
	t.Cleanup(func() { plugin.ReadFeatures([]byte(mql.Features{byte(mql.ResourceContext)})) })
}

func TestClassifyHFError(t *testing.T) {
	// Measured: unauthenticated GET https://huggingface.co/api/settings/webhooks,
	// 2026-12-03.
	unauth := &hfmodels.APIError{StatusCode: 401, Message: "Invalid username or password."}
	got := classifyHFError(unauth)
	assert.Equal(t, llx.ErrorKind_ERROR_KIND_UNAUTHENTICATED, llx.KindOf(got))
	assert.True(t, isAccessDenied(got), "the status must stay readable through the classified error")

	// Synthetic: a token without the right on a repository's settings.
	forbidden := fmt.Errorf("list trusted publishers: %w", &hfmodels.APIError{StatusCode: 403, Message: "forbidden"})
	assert.Equal(t, llx.ErrorKind_ERROR_KIND_FORBIDDEN, llx.KindOf(classifyHFError(forbidden)))

	// Synthetic: rate limited with a wait hint.
	got = classifyHFError(&hfmodels.APIError{StatusCode: 429, RetryAfter: 9 * time.Second})
	assert.Equal(t, llx.ErrorKind_ERROR_KIND_TOO_MANY_REQUESTS, llx.KindOf(got))
	var e *llx.Error
	require.True(t, errors.As(got, &e))
	assert.Equal(t, 9*time.Second, e.RetryAfter)

	// Synthetic: a server error.
	assert.Equal(t, llx.ErrorKind_ERROR_KIND_UNAVAILABLE, llx.KindOf(classifyHFError(&hfmodels.APIError{StatusCode: 502})))

	// Synthetic: a 404 is an absence, not a refusal, and stays unclassified.
	nf := &hfmodels.APIError{StatusCode: 404}
	assert.Same(t, nf, classifyHFError(nf))
	assert.False(t, isAccessDenied(nf))
	assert.True(t, isNotFound(nf))

	// Synthetic: a transport failure never reached the Hub; its text naming a
	// status must not make it one.
	transport := fmt.Errorf("Get \"https://huggingface.co/api/models (status: 403)\": %w", context.DeadlineExceeded)
	assert.Same(t, transport, classifyHFError(transport))
	assert.False(t, isAccessDenied(transport))

	assert.NoError(t, classifyHFError(nil))
}

// Through v14 a refused read keeps its v13 answer (an empty list or a null)
// unless the scan turns on structured errors; then it is returned as the
// classified error (ADR 046 §9).
func TestKeepLegacyRefusal(t *testing.T) {
	// Synthetic: a token refused on the organization's member tokens.
	refused := &hfmodels.APIError{StatusCode: 403}
	notFound := &hfmodels.APIError{StatusCode: 404}
	unavailable := &hfmodels.APIError{StatusCode: 503}

	setStructuredErrors(t, false)
	assert.True(t, keepLegacyRefusal(refused))
	assert.True(t, keepLegacyRefusal(&hfmodels.APIError{StatusCode: 401}))
	assert.False(t, keepLegacyRefusal(unavailable), "a failure to reach the Hub was an error in v13 too")
	assert.False(t, keepLegacyRefusal(nil))
	assert.True(t, orgSettingsUnavailable(refused))
	assert.True(t, orgSettingsUnavailable(notFound))

	setStructuredErrors(t, true)
	assert.False(t, keepLegacyRefusal(refused))
	assert.False(t, orgSettingsUnavailable(refused))
	assert.True(t, orgSettingsUnavailable(notFound), "a missing answer stays empty with structured errors on")
}
