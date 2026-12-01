// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package exec_test

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/exec"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/mqlc"
	"go.mondoo.com/mql/providers-sdk/v1/testutils"
)

// An if whose condition fails is an error, also when the condition is only
// known once a block has run. It used to have no value then, and the error
// was lost: a check written as an if could not tell "the condition failed"
// from "nothing to say".
func TestIfWithAFailedCondition(t *testing.T) {
	rt := testutils.LinuxMock()
	entrypoint := func(query string) *llx.RawData {
		bundle, err := mqlc.Compile(query, nil, mqlc.NewConfigFrom(rt, testutils.Features))
		require.NoError(t, err)
		res, err := exec.ExecuteCode(rt, bundle, nil, testutils.Features)
		require.NoError(t, err)
		return res[bundle.CodeV2.Checksums[bundle.CodeV2.Entrypoints()[0]]].Data
	}

	// contains on a dict runs a block over it, so the condition is known
	// only after the block has run.
	const condition = `parse.json(content: "{\"s\": \"abc\"}").params["s"].contains(file("/does/not/exist").content)`
	failed := entrypoint(condition)
	require.Error(t, failed.Error, "the condition fails on its own")

	got := entrypoint(`if (` + condition + `) { true } else { false }`)
	assert.Equal(t, failed.Error, got.Error, "the if fails with its condition")
	assert.Nil(t, got.Value)
}
