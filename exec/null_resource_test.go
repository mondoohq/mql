// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package exec_test

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/exec"
	"go.mondoo.com/mql/mqlc"
	"go.mondoo.com/mql/providers-sdk/v1/testutils"
)

// A block on a field that names no resource has no value, and a condition
// written as that block does not hold. A file that does not exist has no
// permissions, so no rule about its permissions is met: all and any are
// false, none is true, as they are for the field read without a block. A null
// resource used to count as true here, so all and any held and none did not.
func TestBlockOnANullResourceIsNotACondition(t *testing.T) {
	rt := testutils.LinuxMock()
	answer := func(query string) any {
		bundle, err := mqlc.Compile(query, nil, mqlc.NewConfigFrom(rt, testutils.Features))
		require.NoError(t, err)
		res, err := exec.ExecuteCode(rt, bundle, nil, testutils.Features)
		require.NoError(t, err)
		data := res[bundle.CodeV2.Checksums[bundle.CodeV2.Entrypoints()[0]]].Data
		require.NoError(t, data.Error, query)
		return data.Value
	}

	const files = `[file("/does/not/exist")]`
	assert.Equal(t, false, answer(files+`.all(permissions.user_readable == true)`), "the field, without a block")
	assert.Equal(t, false, answer(files+`.all(permissions { user_readable == true })`))
	assert.Equal(t, false, answer(files+`.any(permissions { user_readable == true })`))
	assert.Equal(t, true, answer(files+`.none(permissions { user_readable == true })`))
}
