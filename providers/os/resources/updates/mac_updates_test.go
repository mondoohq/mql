// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package updates

import (
	"os"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestMacUpdatesParser(t *testing.T) {
	f, err := os.Open("./testdata/com.apple.SoftwareUpdate.plist")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()

	m, err := ParseSoftwarePlistUpdates(f)
	assert.Nil(t, err)
	assert.Equal(t, 4, len(m), "detected the right amount of updates")

	pkg, err := findKb(m, "MSU_UPDATE_21G217_patch_12.6.1")
	require.NoError(t, err)
	assert.Equal(t, "MSU_UPDATE_21G217_patch_12.6.1", pkg.Name, "update detected")
	assert.Equal(t, "macOS Monterey 12.6.1", pkg.Description, "update title detected")
	assert.True(t, pkg.Restart, "a macOS update installs on restart")
	assert.False(t, pkg.RestartUnknown)
	// The identifier predates the _major/_minor suffix.
	assert.Equal(t, "", pkg.Category)
}

// Measured: macOS 26.6.2 VM, /Library/Preferences/com.apple.SoftwareUpdate.plist
// RecommendedUpdates, 2026-12-05. `softwareupdate -l` on macOS 27.2 printed
// "Action: restart" for its macOS update.
func TestMacUpdatesParser_Macos26(t *testing.T) {
	f, err := os.Open("./testdata/com.apple.SoftwareUpdate-macos26.plist")
	require.NoError(t, err)
	defer f.Close()

	m, err := ParseSoftwarePlistUpdates(f)
	require.NoError(t, err)
	require.Len(t, m, 3)

	// name stays the identifier: it is the resource id, and policies key on it.
	patch, err := findKb(m, "MSU_UPDATE_25G342_patch_26.7.3_minor")
	require.NoError(t, err)
	assert.Equal(t, "macOS Tahoe 26.7.3", patch.Description)
	assert.Equal(t, "26.7.3", patch.Version)
	assert.True(t, patch.Restart)
	assert.False(t, patch.RestartUnknown)
	assert.Equal(t, "minor", patch.Category)

	upgrade, err := findKb(m, "MSU_UPDATE_26B131_patch_27.2.1_major")
	require.NoError(t, err)
	assert.True(t, upgrade.Restart)
	assert.Equal(t, "major", upgrade.Category)

	// The plist does not say whether a Safari update needs a restart.
	safari, err := findKb(m, "Safari27.2TahoeAuto")
	require.NoError(t, err)
	assert.True(t, safari.RestartUnknown)
	assert.False(t, safari.Restart)
	assert.Equal(t, "", safari.Category)
}

func TestMacosUpdateCategory(t *testing.T) {
	tests := []struct {
		identifier string
		want       string
	}{
		// Measured: macOS 27.2 VM, RecommendedUpdates, 2026-12-05.
		{"MSU_UPDATE_26B131_patch_27.2.1_minor", "minor"},
		// Measured: macOS 26.6.2 VM, RecommendedUpdates, 2026-12-05.
		{"MSU_UPDATE_26B131_patch_27.2.1_major", "major"},
		// Measured: macOS 12 fixture in testdata (no suffix).
		{"MSU_UPDATE_21G217_patch_12.6.1", ""},
		// Synthetic: suffix must be at the end; no target showed this.
		{"MSU_UPDATE_major_patch_27.2.1", ""},
	}
	for _, tt := range tests {
		t.Run(tt.identifier, func(t *testing.T) {
			assert.Equal(t, tt.want, macosUpdateCategory(tt.identifier))
		})
	}
}
