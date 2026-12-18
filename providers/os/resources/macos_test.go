// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"os"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestParseTimeMachinePreferences(t *testing.T) {
	t.Run("enabled with a local destination", func(t *testing.T) {
		// Measured: macOS 26.6.2 (25G83) VM, 2026-12-05, after `tmutil setdestination`,
		// `tmutil enable` and `tmutil addexclusion -p /Users/Shared`:
		// `defaults export /Library/Preferences/com.apple.TimeMachine -`.
		data, err := os.ReadFile("testdata/timemachine/export-enabled.xml")
		require.NoError(t, err)

		prefs, err := parseTimeMachinePreferences(data)
		require.NoError(t, err)

		assert.Equal(t, true, prefs["AutoBackup"])
		assert.Equal(t, float64(6), prefs["PreferencesVersion"])
		assert.Equal(t, []any{"/Users/Shared"}, prefs["SkipPaths"])
		assert.Equal(t, "EFBC9C28-0893-4806-9321-EB99BEBBD399", prefs["LastDestinationID"])
		// <data> arrives base64-encoded instead of breaking the decode.
		assert.IsType(t, "", prefs["BackupAlias"])

		dests, ok := prefs["Destinations"].([]any)
		require.True(t, ok)
		require.Len(t, dests, 1)
		dest := dests[0].(map[string]any)
		assert.Equal(t, float64(2138615808), dest["BytesAvailable"])
		assert.Equal(t, float64(393216), dest["BytesUsed"])
		assert.Equal(t, float64(23), dest["DestinationVersion"])
		assert.Equal(t, "TMFIX", dest["LastKnownVolumeName"])
	})

	t.Run("domain without a preferences file", func(t *testing.T) {
		// Measured: macOS 27.2 VM, 2026-12-05: `defaults export` of a domain with
		// no file prints an empty dict and exits 0.
		prefs, err := parseTimeMachinePreferences([]byte(`<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict/>
</plist>
`))
		require.NoError(t, err)
		assert.Empty(t, prefs)
	})
}
