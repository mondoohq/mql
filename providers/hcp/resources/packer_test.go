// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/llx"
)

func TestPackerRegistryRefusal(t *testing.T) {
	for _, structured := range []bool{false, true} {
		setStructuredErrors(t, structured)

		// Synthetic: a project without a registry is null in both modes.
		reg := testProject(hcpTestRuntime(t, notFoundAnswer)).GetPackerRegistry()
		require.NoError(t, reg.Error)
		assert.True(t, reg.IsNull())

		// Synthetic: a refused call is null only without structured errors.
		reg = testProject(hcpTestRuntime(t, deniedAnswer)).GetPackerRegistry()
		if structured {
			assert.ErrorIs(t, reg.Error, llx.ErrForbidden)
		} else {
			require.NoError(t, reg.Error)
			assert.True(t, reg.IsNull())
		}
	}
}
