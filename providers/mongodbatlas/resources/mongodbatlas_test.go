// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"errors"
	"net/http"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/llx"
	"go.mongodb.org/atlas-sdk/v20250312029/admin"
)

// orgSettingsFetcher returns a fetch func answering with resp and err, and a
// pointer to the number of times it was called.
func orgSettingsFetcher(settings *admin.OrganizationSettings, status int, err error) (func() (*admin.OrganizationSettings, *http.Response, error), *int) {
	calls := 0
	return func() (*admin.OrganizationSettings, *http.Response, error) {
		calls++
		var resp *http.Response
		if status != 0 {
			resp = &http.Response{StatusCode: status}
		}
		return settings, resp, err
	}, &calls
}

// Synthetic: status codes only; the bodies Atlas sends do not change the outcome.
func TestCachedOrgSettingsCachesRefusal(t *testing.T) {
	enableStructuredErrors(t)
	sdkErr := errors.New("atlas said no")
	fetch, calls := orgSettingsFetcher(nil, http.StatusForbidden, sdkErr)

	var i mqlMongodbatlasInternal
	for range 3 {
		s, err := i.cachedOrgSettings(fetch)
		assert.Nil(t, s)
		assert.ErrorIs(t, err, llx.ErrForbidden)
		assert.ErrorIs(t, err, sdkErr)
	}
	assert.Equal(t, 1, *calls, "one refusal costs one call")
}

// Synthetic: a transport failure with no HTTP response.
func TestCachedOrgSettingsCachesError(t *testing.T) {
	sdkErr := errors.New("connection reset")
	fetch, calls := orgSettingsFetcher(nil, 0, sdkErr)

	var i mqlMongodbatlasInternal
	for range 2 {
		_, err := i.cachedOrgSettings(fetch)
		assert.Same(t, sdkErr, err)
	}
	assert.Equal(t, 1, *calls)
}

// Synthetic: status codes only.
func TestCachedOrgSettingsDegradesWithoutStructuredErrors(t *testing.T) {
	for _, status := range []int{http.StatusUnauthorized, http.StatusForbidden, http.StatusNotFound} {
		fetch, calls := orgSettingsFetcher(nil, status, errors.New("denied"))
		var i mqlMongodbatlasInternal
		for range 2 {
			s, err := i.cachedOrgSettings(fetch)
			assert.NoError(t, err, "status %d", status)
			assert.Nil(t, s)
		}
		assert.Equal(t, 1, *calls, "status %d", status)
	}
}

// Synthetic: a minimal settings payload.
func TestCachedOrgSettingsCachesSettings(t *testing.T) {
	want := &admin.OrganizationSettings{MultiFactorAuthRequired: admin.PtrBool(true)}
	fetch, calls := orgSettingsFetcher(want, http.StatusOK, nil)

	var i mqlMongodbatlasInternal
	for range 2 {
		s, err := i.cachedOrgSettings(fetch)
		require.NoError(t, err)
		assert.Same(t, want, s)
	}
	assert.Equal(t, 1, *calls)
}
