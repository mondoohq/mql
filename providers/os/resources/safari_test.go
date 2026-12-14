// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"errors"
	"os"
	"testing"

	"github.com/spf13/afero"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/llx"
)

const safariContainer = "/Users/testuser/Library/Containers/com.apple.Safari/Data/Library/Safari"

// Measured: macOS 27.2.1, 2026-12-05, Safari with two web extensions and one
// app extension; bundle and team ids replaced. Only the extension the user
// turned on carries Enabled. The legacy ~/Library/Safari/Extensions file does
// not exist.
const safariWebExtensionsPlist = `<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0"><dict>
	<key>com.example.passwords.safari (ABCDE12345)</key>
	<dict>
		<key>AccessibleOrigins</key><array><string>&lt;all_urls&gt;</string></array>
		<key>AddedDate</key><date>2025-10-30T22:46:30Z</date>
		<key>Permissions</key><array><string>storage</string><string>tabs</string></array>
	</dict>
	<key>com.example.blocker.Extension (FGHIJ67890)</key>
	<dict>
		<key>AddedDate</key><date>2026-01-05T18:31:16Z</date>
		<key>Enabled</key><true/>
		<key>EnabledByUserGesture</key><true/>
		<key>EnabledModificationDate</key><date>2026-01-05T18:31:19Z</date>
	</dict>
</dict></plist>`

const safariAppExtensionsPlist = `<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0"><dict>
	<key>com.example.vault.SafariAppExtension (KLMNO13579)</key>
	<dict>
		<key>AddedDate</key><date>2026-11-02T16:02:55Z</date>
	</dict>
</dict></plist>`

func TestReadSafariExtensionStates(t *testing.T) {
	afs := &afero.Afero{Fs: afero.NewMemMapFs()}
	require.NoError(t, afs.WriteFile(safariContainer+"/WebExtensions/Extensions.plist", []byte(safariWebExtensionsPlist), 0o644))
	require.NoError(t, afs.WriteFile(safariContainer+"/AppExtensions/Extensions.plist", []byte(safariAppExtensionsPlist), 0o644))

	states, err := readSafariExtensionStates(afs, "/Users/testuser")
	require.NoError(t, err)
	assert.Equal(t, map[string]bool{
		"com.example.passwords.safari":         false,
		"com.example.blocker.Extension":        true,
		"com.example.vault.SafariAppExtension": false,
	}, states)

	assert.Equal(t, true, safariExtensionEnabled(states, nil, "com.example.blocker.Extension").Value)
	assert.Equal(t, false, safariExtensionEnabled(states, nil, "com.example.passwords.safari").Value)
	// Synthetic: an extension pluginkit lists but Safari has no state for is
	// unknown, not enabled.
	assert.Nil(t, safariExtensionEnabled(states, nil, "com.example.unknown").Value)
}

// Synthetic: a user whose Safari never saw an extension has no state files.
func TestReadSafariExtensionStatesNonExistent(t *testing.T) {
	afs := &afero.Afero{Fs: afero.NewMemMapFs()}
	states, err := readSafariExtensionStates(afs, "/nonexistent/user")
	require.NoError(t, err)
	assert.Empty(t, states)
	assert.Nil(t, safariExtensionEnabled(states, err, "com.example.blocker.Extension").Value)
}

// Synthetic: Safari's container is privacy-protected, and a scan without
// access to it gets EPERM. That is a refusal, never an enabled extension.
func TestReadSafariExtensionStatesDenied(t *testing.T) {
	afs := &afero.Afero{Fs: &denyFs{Fs: afero.NewMemMapFs(), deny: "/Users/testuser/Library/Containers/"}}
	states, err := readSafariExtensionStates(afs, "/Users/testuser")
	require.Error(t, err)
	assert.ErrorIs(t, err, os.ErrPermission)

	got := safariExtensionEnabled(states, err, "com.example.blocker.Extension")
	assert.Nil(t, got.Value)
	assert.NoError(t, got.Error, "before structured errors a refusal reads null")

	enableStructuredErrorsForTest(t)
	got = safariExtensionEnabled(states, err, "com.example.blocker.Extension")
	assert.Nil(t, got.Value)
	require.Error(t, got.Error)
	assert.True(t, errors.Is(got.Error, llx.ErrForbidden))
}

// Synthetic: a state file that does not parse is an error on the field.
func TestReadSafariExtensionStatesMalformed(t *testing.T) {
	afs := &afero.Afero{Fs: afero.NewMemMapFs()}
	require.NoError(t, afs.WriteFile(safariContainer+"/WebExtensions/Extensions.plist", []byte("not a plist"), 0o644))
	states, err := readSafariExtensionStates(afs, "/Users/testuser")
	require.Error(t, err)
	assert.Error(t, safariExtensionEnabled(states, err, "com.example.blocker.Extension").Error)
}
