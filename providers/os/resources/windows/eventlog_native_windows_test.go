// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

//go:build windows

package windows

import (
	"bytes"
	"os/exec"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/sys/windows"
)

// NativeEventLogChannel must report what EventLogChannelScript reports on the
// same host, and fail for a channel the script fails for.
func TestNativeEventLogChannelMatchesPowerShell(t *testing.T) {
	for _, name := range []string{
		"Application",
		"Security", // refused to a standard user
		"Setup",
		"System",
		"Microsoft-Windows-PowerShell/Operational",
		"Microsoft-Windows-WinRM/Operational",       // size declared by the manifest only
		"Microsoft-Windows-Kernel-Process/Analytic", // disabled
	} {
		t.Run(name, func(t *testing.T) {
			before, nativeErr := NativeEventLogChannel(name)

			out, err := exec.Command("powershell.exe", "-NoProfile", "-NonInteractive", "-Command", EventLogChannelScript(name)).Output()
			if err != nil {
				require.Error(t, nativeErr, "PowerShell cannot read the channel: %v", err)
				return
			}
			require.NoError(t, nativeErr)
			want, err := ParseEventLogChannel(bytes.NewReader(out))
			require.NoError(t, err)

			// Events arrive between the reads, so only the count may differ,
			// and a log that is not full or cleared only grows.
			//
			// The count the native call returns can trail the one PowerShell
			// just read. Seen on Microsoft-Windows-PowerShell/Operational,
			// the channel PowerShell itself writes to while this test runs
			// it: PowerShell counted 1010 and the native read after it 1008.
			// So the read after PowerShell is repeated until it has caught
			// up, for at most five seconds.
			after, err := NativeEventLogChannel(name)
			require.NoError(t, err)
			for deadline := time.Now().Add(5 * time.Second); before.RecordCount <= after.RecordCount &&
				after.RecordCount < want.RecordCount && time.Now().Before(deadline); {
				time.Sleep(100 * time.Millisecond)
				after, err = NativeEventLogChannel(name)
				require.NoError(t, err)
			}
			if before.RecordCount <= after.RecordCount {
				assert.GreaterOrEqual(t, want.RecordCount, before.RecordCount)
				assert.LessOrEqual(t, want.RecordCount, after.RecordCount)
			}
			want.RecordCount = before.RecordCount
			assert.Equal(t, want, before)
		})
	}
}

func TestNativeEventLogChannelUnknown(t *testing.T) {
	_, err := NativeEventLogChannel("mqltest-no-such-channel")
	assert.ErrorIs(t, err, windows.Errno(errorEvtChannelMissing))
}
