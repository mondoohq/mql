// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package exec_test

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql"
	"go.mondoo.com/mql/exec"
	"go.mondoo.com/mql/exec/vm"
	"go.mondoo.com/mql/mqlc"
	"go.mondoo.com/mql/providers-sdk/v1/testutils"
)

// The VMExecutor feature runs a query on the vm, and the vm gives the same
// report as the classic executor.
func TestVMExecutorFeature(t *testing.T) {
	if vm.Enabled() {
		t.Log("MQL_EXEC=vm runs every query on the vm: only the vm's half is checked")
	}
	rt := runtime()
	const query = `users.where(uid == 0) { name shell }
sshd.config.params["PermitRootLogin"] != "yes"`
	bundle, err := mqlc.Compile(query, nil, mqlc.NewConfigFrom(rt, testutils.Features))
	require.NoError(t, err)

	before := vm.ReportCounts()
	classic, err := exec.ExecuteCode(rt, bundle, nil, testutils.Features)
	require.NoError(t, err)
	if !vm.Enabled() {
		assert.Equal(t, before, vm.ReportCounts(), "without the feature nothing runs on the vm")
	}

	features := append(mql.Features{}, testutils.Features...)
	features = append(features, byte(mql.VMExecutor))
	before = vm.ReportCounts()
	onVM, err := exec.ExecuteCode(rt, bundle, nil, features)
	require.NoError(t, err)
	assert.Equal(t, before.Ran+1, vm.ReportCounts().Ran, "with the feature the query runs on the vm")

	require.Equal(t, len(classic), len(onVM))
	for checksum, want := range classic {
		got := onVM[checksum]
		require.NotNil(t, got, checksum)
		assert.Equal(t, want.Data.Error, got.Data.Error, checksum)
		assert.Equal(t, want.Data.Type, got.Data.Type, checksum)
		assert.Equal(t, want.Data.Value, got.Data.Value, checksum)
	}
}
