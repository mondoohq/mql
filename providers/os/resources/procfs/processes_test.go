// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package procfs

import (
	"bytes"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/providers-sdk/v1/inventory"
	"go.mondoo.com/mql/providers/os/connection/mock"
)

func TestParseProcessStatus(t *testing.T) {
	trans, err := mock.New(0, &inventory.Asset{}, mock.WithPath("./testdata/process-pid1.toml"))
	require.NoError(t, err)

	f, err := trans.FileSystem().Open("/proc/1/status")
	require.NoError(t, err)
	defer f.Close()

	processStatus, err := ParseProcessStatus(f)
	require.NoError(t, err)

	assert.NotNil(t, processStatus, "process is not nil")
	assert.Equal(t, "bash", processStatus.Executable, "detected process name")
}

func TestParseProcessStatus_PidAndPPidDistinct(t *testing.T) {
	// Pid and PPid must be parsed into their own fields; previously the PPid
	// line was written into Pid, corrupting Pid and leaving PPid at 0.
	status := "Name:\tsshd\n" +
		"State:\tS (sleeping)\n" +
		"Tgid:\t4242\n" +
		"Ngid:\t0\n" +
		"Pid:\t4242\n" +
		"PPid:\t1\n"

	processStatus, err := ParseProcessStatus(bytes.NewBufferString(status))
	require.NoError(t, err)
	require.NotNil(t, processStatus)

	assert.Equal(t, int64(4242), processStatus.Pid, "Pid keeps the process id")
	assert.Equal(t, int64(1), processStatus.PPid, "PPid holds the parent process id")
}

// Measured: Debian 13 (kernel 7.0.14-26-pve), /proc/10/status, 2026-11-03.
// Kernel thread names hold colons; the key ends at the first one.
func TestParseProcessStatus_NameWithColon(t *testing.T) {
	status := "Name:\tkworker/0:0H-i915_cleanup\n" +
		"State:\tI (idle)\n" +
		"Pid:\t10\n"

	processStatus, err := ParseProcessStatus(bytes.NewBufferString(status))
	require.NoError(t, err)

	assert.Equal(t, "kworker/0:0H-i915_cleanup", processStatus.Executable)
	assert.Equal(t, "I (idle)", processStatus.State)
	assert.Equal(t, int64(10), processStatus.Pid)
}

func TestParseProcessCmdline(t *testing.T) {
	trans, err := mock.New(0, &inventory.Asset{}, mock.WithPath("./testdata/process-pid1.toml"))
	require.NoError(t, err)

	f, err := trans.FileSystem().Open("/proc/1/cmdline")
	require.NoError(t, err)
	defer f.Close()

	cmd, err := ParseProcessCmdline(f)
	require.NoError(t, err)
	assert.Equal(t, "/bin/bash", cmd, "detected process name")
}

func TestParseProcessCmdline_Direct(t *testing.T) {
	testCases := []struct {
		name           string
		inputBytes     []byte
		expectedOutput string
	}{
		{
			name:           "single argument with trailing null",
			inputBytes:     []byte("/bin/bash\x00"), // \x00 is the null byte
			expectedOutput: "/bin/bash",
		},
		{
			name:           "multiple arguments with trailing null",
			inputBytes:     []byte("/usr/bin/my-app\x00--option\x00value\x00"),
			expectedOutput: "/usr/bin/my-app --option value",
		},
		{
			name:           "argument with spaces, then trailing null",
			inputBytes:     []byte("/usr/bin/app with spaces\x00-arg\x00"),
			expectedOutput: "/usr/bin/app with spaces -arg",
		},
		{
			name:           "empty cmdline (just a null terminator, e.g., kernel thread)",
			inputBytes:     []byte("\x00"),
			expectedOutput: "",
		},
		{
			name:           "double null (empty argument in middle) then trailing null",
			inputBytes:     []byte("arg1\x00\x00arg3\x00"),
			expectedOutput: "arg1 arg3",
		},
		{
			name:           "cmdline without trailing null (less common, but good to test)",
			inputBytes:     []byte("/bin/no-null"),
			expectedOutput: "/bin/no-null",
		},
		{
			name:           "empty input",
			inputBytes:     []byte{},
			expectedOutput: "",
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			reader := bytes.NewReader(tc.inputBytes)
			cmd, err := ParseProcessCmdline(reader)
			require.NoError(t, err)
			assert.Equal(t, tc.expectedOutput, cmd)
		})
	}
}

// Synthetic: a setuid program run by user 1000, whose effective ID is root's,
// and a status without the line.
func TestParseProcessStatus_EffectiveUid(t *testing.T) {
	processStatus, err := ParseProcessStatus(bytes.NewBufferString("Name:\tpasswd\nUid:\t1000\t0\t0\t0\n"))
	require.NoError(t, err)
	require.NotNil(t, processStatus.EffectiveUid)
	assert.Equal(t, int64(0), *processStatus.EffectiveUid)

	processStatus, err = ParseProcessStatus(bytes.NewBufferString("Name:\tpasswd\n"))
	require.NoError(t, err)
	assert.Nil(t, processStatus.EffectiveUid)
}

func TestParseProcessArgv(t *testing.T) {
	// Synthetic: an argument with a space and an empty argument.
	assert.Equal(t, []string{"app", "two words", "", "-v"}, ParseProcessArgv([]byte("app\x00two words\x00\x00-v\x00")))
	// Synthetic: a process that replaced its arguments with a title.
	assert.Equal(t, []string{"nginx: master process"}, ParseProcessArgv([]byte("nginx: master process")))
	assert.Nil(t, ParseProcessArgv(nil))
}
