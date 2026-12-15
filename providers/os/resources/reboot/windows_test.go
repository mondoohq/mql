// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package reboot

import (
	"errors"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestAnyKeyExists(t *testing.T) {
	// Synthetic: every combination of a key that exists, is missing or cannot
	// be opened; no target showed these.
	refused := errors.New("access denied")
	reader := func(key string) (bool, error) {
		switch key {
		case "present":
			return true, nil
		case "refused":
			return false, refused
		}
		return false, nil
	}

	pending, err := anyKeyExists(reader, []string{"missing", "present"})
	require.NoError(t, err)
	assert.True(t, pending)

	pending, err = anyKeyExists(reader, []string{"missing", "missing"})
	require.NoError(t, err)
	assert.False(t, pending)

	pending, err = anyKeyExists(reader, []string{"refused", "present"})
	require.NoError(t, err, "one existing key settles it")
	assert.True(t, pending)

	_, err = anyKeyExists(reader, []string{"refused", "missing"})
	assert.ErrorIs(t, err, refused, "an unreadable key must not read as no reboot pending")
}
