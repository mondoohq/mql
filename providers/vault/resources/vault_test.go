// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"errors"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestParseTime(t *testing.T) {
	// Measured: build_date of sys/seal-status on Vault 2.0.0.
	built := parseTime("2026-04-13T18:49:01Z")
	require.NotNil(t, built)
	assert.Equal(t, time.Date(2026, 4, 13, 18, 49, 1, 0, time.UTC), *built)

	// Measured: revocation_time_rfc3339 carries nanoseconds.
	revoked := parseTime("2026-11-30T21:55:03.568219454Z")
	require.NotNil(t, revoked)
	assert.Equal(t, 568219454, revoked.Nanosecond())

	// Measured: a certificate that is not revoked answers "".
	assert.Nil(t, parseTime(""))
	// Synthetic: a value that is no time is null, not the year 1.
	assert.Nil(t, parseTime("yesterday"))
}

// Synthetic: the cache keeps a result and retries a failure.
func TestOnce(t *testing.T) {
	var cache once[int]
	calls := 0
	failing := func() (int, error) { calls++; return 0, errors.New("unavailable") }
	working := func() (int, error) { calls++; return 42, nil }

	_, err := cache.get(failing)
	require.Error(t, err)
	got, err := cache.get(working)
	require.NoError(t, err)
	assert.Equal(t, 42, got)
	got, err = cache.get(failing)
	require.NoError(t, err, "a kept result is not fetched again")
	assert.Equal(t, 42, got)
	assert.Equal(t, 2, calls)
}

// Synthetic: a mount without options answers null.
func TestStringMapNil(t *testing.T) {
	assert.Equal(t, map[string]any{}, stringMap(nil))
	assert.Equal(t, map[string]any{"version": "2"}, stringMap(map[string]string{"version": "2"}))
	assert.Equal(t, []any{}, stringList(nil))
}
