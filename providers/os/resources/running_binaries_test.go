// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestBinaryProcessArgs(t *testing.T) {
	// Measured: Windows Server 2025 (fr-FR), 2026-12-05. runningBinaries
	// reported conhost.exe's processes as "failed to retrieve process 5228"
	// once the process had exited; the process resource's values for a
	// running conhost.exe are executable "conhost" and command the path.
	args := binaryProcessArgs(true, `C:\Windows\System32\conhost.exe`, 5228)
	assert.Equal(t, int64(5228), args["pid"].Value)
	assert.Equal(t, "conhost", args["executable"].Value)
	assert.Equal(t, `C:\Windows\System32\conhost.exe`, args["command"].Value)
	assert.Equal(t, "", args["state"].Value)
	// initProcess takes more than two arguments as complete and does not
	// look the pid up again.
	assert.Greater(t, len(args), 2)

	// Synthetic: elsewhere the command line is not known from the listing,
	// so the process resource reads it for the pid.
	args = binaryProcessArgs(false, "/usr/sbin/sshd", 812)
	assert.Equal(t, int64(812), args["pid"].Value)
	assert.Len(t, args, 1)
}
