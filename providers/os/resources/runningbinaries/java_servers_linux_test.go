// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

//go:build linux

package runningbinaries

import (
	"bytes"
	"os"
	"os/exec"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The collector script reads /proc, which only Linux has.
func TestJavaProcScriptReadsTheUser(t *testing.T) {
	// the script itself, run by the shell on this machine
	pid := int64(os.Getpid())
	out, err := exec.Command("sh", "-c", javaProcScript([]int64{pid})).Output()
	require.NoError(t, err)
	procs := parseJavaProcs(bytes.NewReader(out), []int64{pid})
	require.Len(t, procs, 1)
	assert.Equal(t, int64(os.Getuid()), procs[0].Uid)
}
