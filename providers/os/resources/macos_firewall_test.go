// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/providers/os/connection/mock"
	"go.mondoo.com/mql/providers/os/resources/plist"
)

func TestAlfConfigFloat(t *testing.T) {
	tests := []struct {
		name     string
		config   plist.Data
		key      string
		expected float64
		wantErr  bool
	}{
		{
			name:     "valid float value",
			config:   plist.Data{"globalstate": float64(1)},
			key:      "globalstate",
			expected: 1,
		},
		{
			name:    "missing key",
			config:  plist.Data{},
			key:     "globalstate",
			wantErr: true,
		},
		{
			name:    "nil value",
			config:  plist.Data{"globalstate": nil},
			key:     "globalstate",
			wantErr: true,
		},
		{
			name:    "wrong type (string)",
			config:  plist.Data{"globalstate": "1"},
			key:     "globalstate",
			wantErr: true,
		},
		{
			name:     "zero value",
			config:   plist.Data{"globalstate": float64(0)},
			key:      "globalstate",
			expected: 0,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			val, err := alfConfigFloat(tt.config, tt.key)
			if tt.wantErr {
				require.Error(t, err)
				assert.Contains(t, err.Error(), tt.key)
			} else {
				require.NoError(t, err)
				assert.Equal(t, tt.expected, val)
			}
		})
	}
}

func TestAlfConfigString(t *testing.T) {
	tests := []struct {
		name     string
		config   plist.Data
		key      string
		expected string
		wantErr  bool
	}{
		{
			name:     "valid string value",
			config:   plist.Data{"version": "1.6"},
			key:      "version",
			expected: "1.6",
		},
		{
			name:    "missing key",
			config:  plist.Data{},
			key:     "version",
			wantErr: true,
		},
		{
			name:    "wrong type (int)",
			config:  plist.Data{"version": 16},
			key:     "version",
			wantErr: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			val, err := alfConfigString(tt.config, tt.key)
			if tt.wantErr {
				require.Error(t, err)
				assert.Contains(t, err.Error(), tt.key)
			} else {
				require.NoError(t, err)
				assert.Equal(t, tt.expected, val)
			}
		})
	}
}

func TestAlfConfigSlice(t *testing.T) {
	tests := []struct {
		name     string
		config   plist.Data
		key      string
		expected []any
		wantErr  bool
	}{
		{
			name:     "valid slice",
			config:   plist.Data{"exceptions": []any{"a", "b"}},
			key:      "exceptions",
			expected: []any{"a", "b"},
		},
		{
			name:     "empty slice",
			config:   plist.Data{"exceptions": []any{}},
			key:      "exceptions",
			expected: []any{},
		},
		{
			name:    "missing key",
			config:  plist.Data{},
			key:     "exceptions",
			wantErr: true,
		},
		{
			name:    "wrong type (string)",
			config:  plist.Data{"exceptions": "not-a-slice"},
			key:     "exceptions",
			wantErr: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			val, err := alfConfigSlice(tt.config, tt.key)
			if tt.wantErr {
				require.Error(t, err)
				assert.Contains(t, err.Error(), tt.key)
			} else {
				require.NoError(t, err)
				assert.Equal(t, tt.expected, val)
			}
		})
	}
}

// stalePreferencesFile is /Library/Preferences/com.apple.alf.plist as macOS 14
// and earlier left it, with the firewall, stealth mode and logging on and one
// per-app rule. macOS 15 and later never update it.
const stalePreferencesFile = `<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0"><dict>
	<key>allowdownloadsignedenabled</key><integer>0</integer>
	<key>allowsignedenabled</key><integer>0</integer>
	<key>globalstate</key><integer>1</integer>
	<key>loggingenabled</key><integer>1</integer>
	<key>loggingoption</key><integer>2</integer>
	<key>stealthenabled</key><integer>1</integer>
	<key>applications</key><array>
		<dict><key>bundleid</key><string>com.example.app</string><key>path</key><string>/Applications/Example.app</string><key>state</key><integer>0</integer></dict>
	</array>
</dict></plist>
`

// Measured: macOS 27.2 and 26.6.2 VMs, 2026-12-05. With the firewall off and
// a preferences file reading globalstate 1 / stealthenabled 1, socketfilterfw
// printed these replies; the running firewall is what counts.
func TestFirewallLiveStateWinsOverStalePreferencesFile(t *testing.T) {
	fw := newFirewallTestRuntime(t, &mock.TomlData{
		Commands: map[string]*mock.Command{
			socketfilterfwPath + " --getglobalstate": {Stdout: "Firewall is disabled. (State = 0) \n"},
			socketfilterfwPath + " --getstealthmode": {Stdout: "Firewall stealth mode is off \n"},
			socketfilterfwPath + " --getallowsigned": {Stdout: "Automatically allow built-in signed software ENABLED. \nAutomatically allow downloaded signed software ENABLED. \n"},
			socketfilterfwPath + " --listapps":       {Stdout: "Total number of apps = 0 \n"},
		},
		Files: map[string]*mock.MockFileData{
			"/Library/Preferences/com.apple.alf.plist": {Content: stalePreferencesFile},
		},
	})

	enabled, err := fw.enabled()
	require.NoError(t, err)
	assert.False(t, enabled)

	blockAll, err := fw.blockAllIncoming()
	require.NoError(t, err)
	assert.False(t, blockAll)

	stealth, err := fw.stealthEnabled()
	require.NoError(t, err)
	assert.False(t, stealth)

	signed, err := fw.allowSignedApps()
	require.NoError(t, err)
	assert.True(t, signed)

	downloaded, err := fw.allowDownloadSignedApps()
	require.NoError(t, err)
	assert.True(t, downloaded)

	apps, err := fw.applications()
	require.NoError(t, err)
	assert.Empty(t, apps)
}

// Synthetic: with socketfilterfw silent, a configuration profile beats the
// preferences file, including LoggingOption, for which socketfilterfw has no
// getter at all.
func TestFirewallProfileWinsOverStalePreferencesFile(t *testing.T) {
	fw := newFirewallTestRuntime(t, &mock.TomlData{
		Files: map[string]*mock.MockFileData{
			"/Library/Preferences/com.apple.alf.plist": {Content: stalePreferencesFile},
			managedFirewallPlist: {Content: `<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0"><dict>
	<key>EnableFirewall</key><false/>
	<key>EnableStealthMode</key><false/>
	<key>AllowSigned</key><true/>
	<key>AllowSignedApp</key><true/>
	<key>LoggingOption</key><string>throttled</string>
</dict></plist>
`},
		},
	})

	enabled, err := fw.enabled()
	require.NoError(t, err)
	assert.False(t, enabled)

	stealth, err := fw.stealthEnabled()
	require.NoError(t, err)
	assert.False(t, stealth)

	detail, err := fw.loggingDetail()
	require.NoError(t, err)
	assert.Equal(t, "throttled", detail)

	signed, err := fw.allowSignedApps()
	require.NoError(t, err)
	assert.True(t, signed)

	downloaded, err := fw.allowDownloadSignedApps()
	require.NoError(t, err)
	assert.True(t, downloaded)
}

// Synthetic: socketfilterfw answers nothing and no profile is installed, as on
// a macOS 14 or earlier host where socketfilterfw fails. The preferences file
// is then the only source, and its numbers map onto the fields.
func TestFirewallPreferencesFileFallback(t *testing.T) {
	fw := newFirewallTestRuntime(t, &mock.TomlData{
		Files: map[string]*mock.MockFileData{
			"/Library/Preferences/com.apple.alf.plist": {Content: `<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0"><dict>
	<key>allowsignedenabled</key><integer>1</integer>
	<key>allowdownloadsignedenabled</key><integer>0</integer>
	<key>globalstate</key><integer>2</integer>
	<key>loggingenabled</key><integer>1</integer>
	<key>loggingoption</key><integer>2</integer>
	<key>stealthenabled</key><integer>1</integer>
	<key>applications</key><array>
		<dict><key>bundleid</key><string>com.example.app</string><key>path</key><string>/Applications/Example.app</string><key>state</key><integer>0</integer></dict>
		<dict><key>bundleid</key><string>com.example.nopath</string><key>state</key><integer>1</integer></dict>
		<dict><key>state</key><integer>1</integer></dict>
	</array>
</dict></plist>
`},
		},
	})

	enabled, err := fw.enabled()
	require.NoError(t, err)
	assert.True(t, enabled)

	blockAll, err := fw.blockAllIncoming()
	require.NoError(t, err)
	assert.True(t, blockAll)

	stealth, err := fw.stealthEnabled()
	require.NoError(t, err)
	assert.True(t, stealth)

	logging, err := fw.loggingEnabled()
	require.NoError(t, err)
	assert.True(t, logging)

	detail, err := fw.loggingDetail()
	require.NoError(t, err)
	assert.Equal(t, "brief", detail)

	signed, err := fw.allowSignedApps()
	require.NoError(t, err)
	assert.True(t, signed)

	downloaded, err := fw.allowDownloadSignedApps()
	require.NoError(t, err)
	assert.False(t, downloaded)

	apps, err := fw.applications()
	require.NoError(t, err)
	require.Len(t, apps, 3)
	var names []string
	var ids []string
	var states []int64
	for _, a := range apps {
		app := a.(*mqlMacosFirewallApp)
		names = append(names, app.Name.Data)
		ids = append(ids, app.BundleId.Data)
		states = append(states, app.State.Data)
	}
	assert.Equal(t, []string{"/Applications/Example.app", "com.example.nopath", "unknown-2"}, names)
	assert.Equal(t, []string{"com.example.app", "com.example.nopath", ""}, ids)
	assert.Equal(t, []int64{0, 1, 1}, states)
}
