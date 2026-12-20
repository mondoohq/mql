// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"errors"
	"testing"

	"github.com/stretchr/testify/assert"
	"go.mondoo.com/mql/llx"
)

func TestLoadOnceRetriesTransientFailure(t *testing.T) {
	// Synthetic: the first read times out, the second succeeds; the timeout
	// must not stick for the rest of the scan.
	var once loadOnce
	var loadErr error
	calls := 0
	results := []error{errors.New("context deadline exceeded"), nil}
	load := func() {
		loadErr = results[calls]
		calls++
	}

	assert.Error(t, once.Do(load, &loadErr))
	assert.False(t, once.settled())
	assert.NoError(t, once.Do(load, &loadErr))
	assert.True(t, once.settled())
	assert.NoError(t, once.Do(load, &loadErr))
	assert.Equal(t, 2, calls, "a settled load is not run again")
}

func TestLoadOnceKeepsLastingFailure(t *testing.T) {
	// Synthetic: a refused token is the agent's answer, and asking again
	// would only repeat it.
	var once loadOnce
	var loadErr error
	calls := 0
	load := func() {
		loadErr = llx.Forbidden(errors.New("Permission denied"))
		calls++
	}

	assert.True(t, errors.Is(once.Do(load, &loadErr), llx.ErrForbidden))
	assert.True(t, errors.Is(once.Do(load, &loadErr), llx.ErrForbidden))
	assert.Equal(t, 1, calls)
}

func TestIsTransientError(t *testing.T) {
	// Synthetic: one error per kind the classifier produces.
	assert.True(t, isTransientError(errors.New("connection refused")))
	assert.True(t, isTransientError(llx.TooManyRequests(errors.New("429"))))
	assert.True(t, isTransientError(llx.Unavailable(errors.New("503"))))
	assert.False(t, isTransientError(llx.Forbidden(errors.New("403"))))
	assert.False(t, isTransientError(llx.Unauthenticated(errors.New("401"))))
	assert.False(t, isTransientError(llx.NotApplicable(errEnterpriseOnly)))
	assert.False(t, isTransientError(llx.MalformedData(errors.New("bad json"))))
}
