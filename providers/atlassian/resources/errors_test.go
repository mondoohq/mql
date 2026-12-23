// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"testing"

	"github.com/ctreminiom/go-atlassian/v2/pkg/infra/models"
	"github.com/stretchr/testify/assert"
	"go.mondoo.com/mql/llx"
)

func TestClassifyAtlassianError(t *testing.T) {
	// Synthetic: the errors the SDK returns for each status; no live site was read.
	sdkErr := models.ErrInvalidStatusCode
	for code, want := range map[int]error{
		401: llx.ErrUnauthenticated,
		403: llx.ErrForbidden,
		410: llx.ErrGone,
		429: llx.ErrTooManyRequests,
		500: llx.ErrTargetUnavailable,
		503: llx.ErrTargetUnavailable,
	} {
		err := classifyAtlassianError(sdkErr, &models.ResponseScheme{Code: code})
		assert.ErrorIs(t, err, want, "status %d", code)
		assert.ErrorIs(t, err, sdkErr, "status %d must keep the SDK error", code)
	}

	assert.Equal(t, sdkErr, classifyAtlassianError(sdkErr, &models.ResponseScheme{Code: 400}))
	assert.Equal(t, sdkErr, classifyAtlassianError(sdkErr, nil), "a transport error has no response")
	assert.NoError(t, classifyAtlassianError(nil, &models.ResponseScheme{Code: 200}))
}
