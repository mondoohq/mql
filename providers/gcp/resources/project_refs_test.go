// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"errors"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
)

func TestProjectOf(t *testing.T) {
	t.Run("empty project id reads as null", func(t *testing.T) {
		// Synthetic: a resource whose projectId was never set.
		var field plugin.TValue[*mqlGcpProject]
		proj, err := projectOf(nil, &field, &plugin.TValue[string]{})
		require.NoError(t, err)
		assert.Nil(t, proj)
		assert.Equal(t, plugin.StateIsSet|plugin.StateIsNull, field.State)
	})

	t.Run("project id error propagates", func(t *testing.T) {
		// Synthetic: the projectId field itself failed to resolve.
		var field plugin.TValue[*mqlGcpProject]
		want := errors.New("boom")
		_, err := projectOf(nil, &field, &plugin.TValue[string]{Error: want})
		assert.ErrorIs(t, err, want)
		assert.NotEqual(t, plugin.StateIsSet|plugin.StateIsNull, field.State)
	})
}
