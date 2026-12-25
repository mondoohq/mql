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

// maxRecordLag is how many records PowerShell's count may be ahead of the
// native read on a channel PowerShell writes to (observed gaps: 2 and 1).
const maxRecordLag = 5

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
			// just read. The native side reads EvtGetLogInfo's
			// EvtLogNumberOfLogRecords, PowerShell the RecordCount of
			// Get-WinEvent -ListLog, at different moments on a log that is
			// being written to. Why the later native read can still be
			// behind is not known. Seen on
			// Microsoft-Windows-PowerShell/Operational, the channel PowerShell
			// itself writes to while this test runs it: PowerShell counted 1010
			// and the native read after it 1008 (a gap of 2), and later 983
			// against 982 (a gap of 1), the second time even after the
			// catch-up loop below. Waiting does not close the gap reliably, so
			// PowerShell may be ahead of the native read by at most
			// maxRecordLag records on a channel PowerShell writes to. Every
			// other channel must match exactly.
			lag := int64(0)
			if name == "Microsoft-Windows-PowerShell/Operational" {
				lag = maxRecordLag
			}
			after, err := NativeEventLogChannel(name)
			require.NoError(t, err)
			for deadline := time.Now().Add(5 * time.Second); before.RecordCount <= after.RecordCount &&
				after.RecordCount+lag < want.RecordCount && time.Now().Before(deadline); {
				time.Sleep(100 * time.Millisecond)
				after, err = NativeEventLogChannel(name)
				require.NoError(t, err)
			}
			if before.RecordCount <= after.RecordCount {
				assert.GreaterOrEqual(t, want.RecordCount, before.RecordCount)
				assert.LessOrEqual(t, want.RecordCount, after.RecordCount+lag)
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
