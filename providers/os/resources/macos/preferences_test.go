// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package macos

import (
	"bytes"
	"encoding/base64"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/providers-sdk/v1/inventory"
	"go.mondoo.com/mql/providers/os/connection/mock"
)

func TestPreferences(t *testing.T) {
	mock, err := mock.New(0, &inventory.Asset{
		Platform: &inventory.Platform{
			Name:    "macos",
			Version: "13.0",
			Family:  []string{"macos"},
		},
	}, mock.WithPath("./testdata/user_preferences.toml"))
	require.NoError(t, err)

	prefs := &Preferences{
		connection: mock,
	}

	preferences, err := prefs.UserHostPreferences()
	require.NoError(t, err)
	assert.NotNil(t, preferences["com.apple.Bluetooth"])
	assert.NotNil(t, preferences["com.apple.MIDI"])

	preferences, err = prefs.UserPreferences()
	require.NoError(t, err)
	assert.NotNil(t, preferences["com.apple.iCal.helper"])
	assert.NotNil(t, preferences["com.apple.iChat"])
}

func TestUserPreferencesDates(t *testing.T) {
	mock, err := mock.New(0, &inventory.Asset{
		Platform: &inventory.Platform{
			Name:    "macos",
			Version: "27.2.1",
			Family:  []string{"macos"},
		},
	}, mock.WithPath("./testdata/user_preferences_dates.toml"))
	require.NoError(t, err)

	prefs := &Preferences{connection: mock}
	preferences, err := prefs.UserPreferences()
	require.NoError(t, err)

	far := preferences["com.mondoo.test185"]
	require.NotNil(t, far)
	assert.Equal(t, "2147483647-09-07T09:46:40Z", far["FarFuture"])
	assert.Equal(t, time.Date(2024, 5, 1, 12, 30, 0, 0, time.UTC), far["Normal"])
	assert.Equal(t, "test", far["Name"])

	// A domain that cannot be decoded is left out; the others are kept.
	assert.NotContains(t, preferences, "com.example.broken")
	assert.Equal(t, map[string]any{"Proxies": "none"}, preferences["com.apple.iChat"])
}

func TestParsePreferencesBinaryWideDate(t *testing.T) {
	// Measured: ~/Library/Preferences/com.mondoo.test185.plist as cfprefsd
	// wrote it on macOS 27.2.1 (26B131), 2026-12-04; the same bytes as the
	// binary case in plist_test.go. The binary format keeps the full year.
	bin, err := base64.StdEncoding.DecodeString("YnBsaXN0MDDTAQIDBAUGVk5vcm1hbFROYW1lWUZhckZ1dHVyZTNBxfE2pAAAAFR0ZXN0M0N2NFeF2KAACA8WGyUuMwAAAAAAAAEBAAAAAAAAAAcAAAAAAAAAAAAAAAAAAAA8")
	require.NoError(t, err)

	res, err := ParsePreferences(bytes.NewReader(bin))
	require.NoError(t, err)
	assert.Equal(t, "3168875851-09-07T09:46:40Z", res["FarFuture"])
	assert.Equal(t, "test", res["Name"])
}

func TestPreferencesQuotesDomains(t *testing.T) {
	const doc = `<?xml version="1.0" encoding="UTF-8"?><plist version="1.0"><dict><key>k</key><string>v</string></dict></plist>`
	// Synthetic: domain names that a shell or defaults would not take as one
	// name.
	m, err := mock.New(0, &inventory.Asset{}, mock.WithData(&mock.TomlData{Commands: map[string]*mock.Command{
		"defaults domains":                {Stdout: "com.example.a, My App;x, -g\n"},
		"defaults export com.example.a -": {Stdout: doc},
		"defaults export 'My App;x' -":    {Stdout: doc},
		"defaults export -g -":            {Stdout: doc},
	}}))
	require.NoError(t, err)

	preferences, err := NewPreferences(m).UserPreferences()
	require.NoError(t, err)
	assert.Equal(t, map[string]map[string]any{"com.example.a": {"k": "v"}, "My App;x": {"k": "v"}}, preferences)
}
