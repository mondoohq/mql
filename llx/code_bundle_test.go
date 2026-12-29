// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package llx_test

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/exec"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/mqlc"
	"go.mondoo.com/mql/providers-sdk/v1/testutils"
)

// An `if` next to another assertion.
func TestResults2AssessmentWithElementErrors(t *testing.T) {
	rt := testutils.LinuxMock()
	// This cannot be read on the recorded system, which is not Windows.
	const broken = `windows.deviceGuard.credentialGuardConfig == 1`

	for _, test := range []struct {
		name, query string
		success     bool
		err         bool
	}{
		{"an assertion in it fails", `if (true) { 1 == 2 }`, false, false},
		{"it cannot be computed", `if (true) { ` + broken + ` }`, false, true},
		{"its condition cannot be", `if (` + broken + `) { 1 == 1 }`, false, true},
		{"its assertion holds", `if (true) { 1 == 1 }`, true, false},
		{"it is not taken", `if (false) { 1 == 2 }`, true, false},
		{"it asserts nothing", `if (true) { [1].length }`, true, false},
	} {
		t.Run(test.name, func(t *testing.T) {
			bundle, err := mqlc.Compile(test.query+"\n1 == 1", nil, mqlc.NewConfigFrom(rt, testutils.Features))
			require.NoError(t, err)
			results, err := exec.ExecuteCode(rt, bundle, nil, testutils.Features)
			require.NoError(t, err)
			lookup := func(s string) (*llx.RawResult, bool) {
				res, ok := results[s]
				return res, ok
			}

			// Without the feature an `if` is left out.
			assessment := llx.Results2AssessmentLookupV2(bundle, lookup)
			require.NotNil(t, assessment)
			assert.True(t, assessment.Success)
			assert.Len(t, assessment.Results, 1)

			assessment = llx.Results2AssessmentWithElementErrors(bundle, lookup)
			require.NotNil(t, assessment)
			assert.Equal(t, test.success, assessment.Success)
			if test.success {
				assert.Len(t, assessment.Results, 1)
				return
			}
			require.Len(t, assessment.Results, 2)
			assert.False(t, assessment.Results[0].Success)
			assert.Equal(t, test.err, assessment.Results[0].Error != "")
		})
	}

	// Without another assertion the data is printed, which shows the block.
	bundle, err := mqlc.Compile(`if (true) { 1 == 2 }`, nil, mqlc.NewConfigFrom(rt, testutils.Features))
	require.NoError(t, err)
	results, err := exec.ExecuteCode(rt, bundle, nil, testutils.Features)
	require.NoError(t, err)
	assert.Nil(t, llx.Results2AssessmentWithElementErrors(bundle, func(s string) (*llx.RawResult, bool) {
		res, ok := results[s]
		return res, ok
	}))
}
